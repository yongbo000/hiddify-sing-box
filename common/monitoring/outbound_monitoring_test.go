package monitoring

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	logbox "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	singlogger "github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

// fakeOutbound is the minimal adapter.Outbound used by the monitoring tests.
type fakeOutbound struct {
	tag   string
	ready atomic.Bool
}

func newFakeOutbound(tag string) *fakeOutbound {
	outbound := &fakeOutbound{tag: tag}
	outbound.ready.Store(true)
	return outbound
}

func (o *fakeOutbound) Type() string           { return "fake" }
func (o *fakeOutbound) Tag() string            { return o.tag }
func (o *fakeOutbound) Network() []string      { return []string{"tcp"} }
func (o *fakeOutbound) Dependencies() []string { return nil }
func (o *fakeOutbound) DisplayType() string    { return "Fake" }
func (o *fakeOutbound) IsReady() bool          { return o.ready.Load() }
func (o *fakeOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("fake outbound: dial not implemented")
}
func (o *fakeOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("fake outbound: listen packet not implemented")
}

// newTestMonitoring builds an OutboundMonitoring without a service context.
// Only the fields touched by enqueueTask/executeTask/applyResult are populated.
func newTestMonitoring(t *testing.T, tags ...string) *OutboundMonitoring {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	m := &OutboundMonitoring{
		ctx:            ctx,
		cancel:         cancel,
		logger:         logbox.ContextLogger(singlogger.NOP()),
		outbounds:      make(map[string]*outboundState),
		groups:         make(map[string]*groupState),
		history:        urltest.NewHistoryStorage(),
		urls:           []string{defaultURLTest},
		urlTestTimeout: defaultURLTestTimeout,
		mainInterval:   defaultInterval,
		priorityQueue:  make(chan *testTask, 16),
		normalQueue:    make(chan *testTask, 16),
	}
	for _, tag := range tags {
		m.outbounds[tag] = &outboundState{
			outbound:  newFakeOutbound(tag),
			groupTags: []string{},
			invalid:   true,
		}
	}
	t.Cleanup(cancel)
	return m
}

// concurrencyRecorder counts in-flight testFn invocations and the observed
// maximum concurrency for a single outbound.
type concurrencyRecorder struct {
	inflight      atomic.Int32
	maxConcurrent atomic.Int32
	executions    atomic.Int32
}

func (r *concurrencyRecorder) enter() {
	r.executions.Add(1)
	current := r.inflight.Add(1)
	for {
		max := r.maxConcurrent.Load()
		if current <= max || r.maxConcurrent.CompareAndSwap(max, current) {
			break
		}
	}
}

func (r *concurrencyRecorder) leave() {
	r.inflight.Add(-1)
}

func TestDefaultURLTestTimeout(t *testing.T) {
	if defaultURLTestTimeout != 10*time.Second {
		t.Fatalf("defaultURLTestTimeout = %v, want 10s", defaultURLTestTimeout)
	}
}

// TestNewOutboundMonitoringUsesDefaultURLTestTimeout verifies the constructor
// fallback is wired to defaultURLTestTimeout rather than a hardcoded 5s.
func TestNewOutboundMonitoringUsesDefaultURLTestTimeout(t *testing.T) {
	m, err := NewOutboundMonitoring(context.Background(), logbox.ContextLogger(singlogger.NOP()), option.MonitoringOptions{})
	if err != nil {
		t.Fatalf("NewOutboundMonitoring() error = %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.urlTestTimeout != 10*time.Second {
		t.Fatalf("urlTestTimeout = %v, want 10s", m.urlTestTimeout)
	}
	if m.ctx.Err() != nil {
		// Guard against a background ctx without cancel wiring.
		t.Fatal("monitoring context was already cancelled")
	}
}

// TestExecuteTaskSuppressesConcurrentDuplicates ensures that N concurrent
// executeTask calls for the same outbound never run two probes at once.
func TestExecuteTaskSuppressesConcurrentDuplicates(t *testing.T) {
	const tag = "outbound-1"
	const goroutines = 20

	m := newTestMonitoring(t, tag)
	recorder := &concurrencyRecorder{}
	m.testFn = func(parent context.Context, outboundTag string) (adapter.URLTestHistory, error) {
		recorder.enter()
		defer recorder.leave()
		time.Sleep(100 * time.Millisecond)
		return adapter.URLTestHistory{Time: time.Now(), Delay: 106}, nil
	}

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			m.executeTask(&testTask{outboundTag: tag, cycleID: 1})
		}()
	}
	wg.Wait()

	if got := recorder.maxConcurrent.Load(); got != 1 {
		t.Fatalf("max concurrent probes = %d, want 1", got)
	}
	if got := recorder.executions.Load(); got < 1 {
		t.Fatalf("executions = %d, want at least 1", got)
	}
	state := m.outbounds[tag]
	state.mu.Lock()
	testing, delay := state.testing, state.history.Delay
	state.mu.Unlock()
	if testing {
		t.Fatal("state.testing still true after all tasks finished")
	}
	if delay != 106 {
		t.Fatalf("history delay = %d, want 106", delay)
	}
}

// TestEnqueueTaskSuppressesConcurrentDuplicates drives the queues with many
// concurrent enqueues for the same outbound and a single worker.
func TestEnqueueTaskSuppressesConcurrentDuplicates(t *testing.T) {
	const tag = "outbound-1"
	const goroutines = 20

	m := newTestMonitoring(t, tag)
	recorder := &concurrencyRecorder{}
	m.testFn = func(parent context.Context, outboundTag string) (adapter.URLTestHistory, error) {
		recorder.enter()
		defer recorder.leave()
		time.Sleep(100 * time.Millisecond)
		return adapter.URLTestHistory{Time: time.Now(), Delay: 106}, nil
	}

	workerCtx, stopWorker := context.WithCancel(m.ctx)
	var workerWG sync.WaitGroup
	workerWG.Add(1)
	drain := func() {
		workerWG.Wait()
		// Execute anything still sitting in the queues so the execution count is
		// deterministic once every accepted task has actually run.
		for {
			select {
			case task := <-m.priorityQueue:
				m.executeTask(task)
			case task := <-m.normalQueue:
				m.executeTask(task)
			default:
				return
			}
		}
	}
	go func() {
		defer workerWG.Done()
		for {
			select {
			case <-workerCtx.Done():
				return
			case task := <-m.priorityQueue:
				m.executeTask(task)
			case task := <-m.normalQueue:
				m.executeTask(task)
			}
		}
	}()

	var accepted atomic.Int32
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func(index int) {
			defer wg.Done()
			task := &testTask{outboundTag: tag, cycleID: uint64(index + 1)}
			if index%2 == 0 {
				task.priority = true
			}
			if m.enqueueTask(task) {
				accepted.Add(1)
			}
		}(i)
	}
	wg.Wait()

	stopWorker()
	drain()

	if got := accepted.Load(); got < 1 {
		t.Fatalf("accepted tasks = %d, want at least 1", got)
	}
	if got := recorder.maxConcurrent.Load(); got != 1 {
		t.Fatalf("max concurrent probes = %d, want 1", got)
	}
	if executions := recorder.executions.Load(); executions != accepted.Load() {
		t.Fatalf("executions = %d, want %d (one per accepted task)", executions, accepted.Load())
	}
}

// TestExecuteTaskDuplicateDeliversHistory proves a suppressed duplicate returns
// promptly with the in-flight history, does not clear state.testing, and does
// not run another probe.
func TestExecuteTaskDuplicateDeliversHistory(t *testing.T) {
	const tag = "outbound-1"

	m := newTestMonitoring(t, tag)
	m.outbounds[tag].history = adapter.URLTestHistory{Time: time.Now(), Delay: 106}
	gate := make(chan struct{})
	recorder := &concurrencyRecorder{}
	m.testFn = func(parent context.Context, outboundTag string) (adapter.URLTestHistory, error) {
		recorder.enter()
		defer recorder.leave()
		<-gate
		return adapter.URLTestHistory{Time: time.Now(), Delay: 42}, nil
	}

	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		m.executeTask(&testTask{outboundTag: tag, cycleID: 1})
	}()

	deadline := time.Now().Add(5 * time.Second)
	for recorder.inflight.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("first probe did not start")
		}
		time.Sleep(time.Millisecond)
	}

	resultCh := make(chan testOutcome, 1)
	m.executeTask(&testTask{outboundTag: tag, cycleID: 2, priority: true, resultCh: resultCh})

	select {
	case outcome := <-resultCh:
		if outcome.history.Delay != 106 {
			t.Fatalf("duplicate outcome delay = %d, want in-flight 106", outcome.history.Delay)
		}
		if outcome.err != nil {
			t.Fatalf("duplicate outcome err = %v, want nil", outcome.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("duplicate task did not deliver a result")
	}

	if executions := recorder.executions.Load(); executions != 1 {
		t.Fatalf("executions = %d, want 1 (duplicate must not probe)", executions)
	}
	state := m.outbounds[tag]
	state.mu.Lock()
	testing := state.testing
	state.mu.Unlock()
	if !testing {
		t.Fatal("duplicate task cleared the in-flight state.testing flag")
	}

	close(gate)
	<-firstDone
	state.mu.Lock()
	testing = state.testing
	state.mu.Unlock()
	if testing {
		t.Fatal("state.testing still true after the in-flight probe finished")
	}
}

// TestEnqueueTaskGuards covers the testing flag and the cross-queue guards.
func TestEnqueueTaskGuards(t *testing.T) {
	const tag = "outbound-1"
	m := newTestMonitoring(t, tag)
	state := m.outbounds[tag]

	// A probe already in flight suppresses both queue types.
	state.mu.Lock()
	state.testing = true
	state.mu.Unlock()
	if m.enqueueTask(&testTask{outboundTag: tag, cycleID: 1, priority: true}) {
		t.Fatal("enqueueTask accepted a priority task while a probe is in flight")
	}
	if m.enqueueTask(&testTask{outboundTag: tag, cycleID: 1}) {
		t.Fatal("enqueueTask accepted a normal task while a probe is in flight")
	}
	state.mu.Lock()
	state.testing = false
	state.mu.Unlock()

	// A queued normal task blocks a priority enqueue and vice versa.
	if !m.enqueueTask(&testTask{outboundTag: tag, cycleID: 1}) {
		t.Fatal("first normal enqueue was rejected")
	}
	if m.enqueueTask(&testTask{outboundTag: tag, cycleID: 2, priority: true}) {
		t.Fatal("priority enqueue accepted while a normal task is queued")
	}
	state.mu.Lock()
	state.queued = false
	state.enqueuedCycle = 0
	state.mu.Unlock()

	if !m.enqueueTask(&testTask{outboundTag: tag, cycleID: 2, priority: true}) {
		t.Fatal("first priority enqueue was rejected")
	}
	if m.enqueueTask(&testTask{outboundTag: tag, cycleID: 3}) {
		t.Fatal("normal enqueue accepted while a priority task is queued")
	}
}

// TestConcurrentEnqueueNeverSetsBothQueues checks that the two queues are never
// armed for the same outbound at the same time.
func TestConcurrentEnqueueNeverSetsBothQueues(t *testing.T) {
	const tag = "outbound-1"
	const goroutines = 64

	m := newTestMonitoring(t, tag)
	state := m.outbounds[tag]

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func(index int) {
			defer wg.Done()
			m.enqueueTask(&testTask{outboundTag: tag, cycleID: uint64(index + 1), priority: index%2 == 0})
		}(i)
	}
	wg.Wait()

	state.mu.Lock()
	defer state.mu.Unlock()
	if state.queued && state.priorityQueued {
		t.Fatal("both normal and priority queues are armed for the same outbound")
	}
	if !state.queued && !state.priorityQueued {
		t.Fatal("no queue was armed after concurrent enqueues")
	}
}

// drainPriority returns the outbound tags currently waiting in the priority
// queue (non-blocking) and clears their queued flags.
func drainPriority(m *OutboundMonitoring) []string {
	var tags []string
	for {
		select {
		case task := <-m.priorityQueue:
			tags = append(tags, task.outboundTag)
			if state := m.outbounds[task.outboundTag]; state != nil {
				state.mu.Lock()
				state.priorityQueued = false
				state.mu.Unlock()
			}
		default:
			return tags
		}
	}
}

func waitPriority(t *testing.T, m *OutboundMonitoring, want string) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case task := <-m.priorityQueue:
			if state := m.outbounds[task.outboundTag]; state != nil {
				state.mu.Lock()
				state.priorityQueued = false
				state.mu.Unlock()
			}
			if task.outboundTag == want {
				return
			}
		case <-deadline:
			t.Fatalf("expected a priority probe for %q", want)
		}
	}
}

func succeed(m *OutboundMonitoring, tag string, delay uint16) {
	m.applyResult(testOutcome{outboundTag: tag, history: adapter.URLTestHistory{Time: time.Now(), Delay: delay, TotalDelay: delay * 3}})
}

func fail(m *OutboundMonitoring, tag string) {
	m.applyResult(testOutcome{outboundTag: tag, history: adapter.URLTestHistory{Time: time.Now(), Delay: TimeoutDelay}, err: errors.New("i/o timeout")})
}

func stateOf(m *OutboundMonitoring, tag string) (adapter.URLTestHistory, bool) {
	state := m.outbounds[tag]
	state.mu.Lock()
	defer state.mu.Unlock()
	history := state.history
	history.Stats = state.history.Stats.Clone()
	return history, state.invalid
}

// A failure while no other outbound has recently proven the local network
// healthy (phone offline, weak signal) must not be held against the node.
func TestApplyResultUnattributedFailureIsNotCounted(t *testing.T) {
	m := newTestMonitoring(t, "a", "b")
	m.confirmDelay = time.Millisecond

	// a has a live good delay, then fails with no global evidence.
	succeed(m, "a", 106)
	drainPriority(m)
	fail(m, "a")

	history, invalid := stateOf(m, "a")
	if history.Delay != 106 || invalid {
		t.Fatalf("delay=%d invalid=%v, want preserved 106 and valid", history.Delay, invalid)
	}
	if n := len(history.Stats.Samples); n != 1 || history.Stats.ConsecutiveFailures != 0 {
		t.Fatalf("samples=%d consecutiveFailures=%d, want the failure ignored", n, history.Stats.ConsecutiveFailures)
	}
	// A reference probe through another outbound verifies connectivity.
	waitPriority(t, m, "b")

	// Once b proves the network healthy, a is re-probed.
	succeed(m, "b", 150)
	waitPriority(t, m, "a")
}

// With global evidence, a single failure is a suspicion only: the last good
// delay is kept and a confirmation probe is scheduled; the second
// consecutive failure confirms the outage.
func TestApplyResultConfirmsOutageAfterConsecutiveFailures(t *testing.T) {
	m := newTestMonitoring(t, "a", "b")
	m.confirmDelay = time.Millisecond

	succeed(m, "a", 120)
	succeed(m, "b", 150) // b proves the local network healthy
	drainPriority(m)

	fail(m, "a")
	history, invalid := stateOf(m, "a")
	if history.Delay != 120 || invalid || history.Stats.Down {
		t.Fatalf("after 1 failure: delay=%d invalid=%v down=%v, want 120/false/false", history.Delay, invalid, history.Stats.Down)
	}
	if stored := m.history.LoadURLTestHistory("a"); stored == nil || stored.Delay != 120 {
		t.Fatalf("stored history = %+v, want preserved delay 120", stored)
	}
	waitPriority(t, m, "a") // confirmation probe

	succeed(m, "b", 150) // keep evidence fresh
	fail(m, "a")
	history, invalid = stateOf(m, "a")
	if history.Delay != TimeoutDelay || !invalid || !history.Stats.Down {
		t.Fatalf("after 2 failures: delay=%d invalid=%v down=%v, want timeout/true/true", history.Delay, invalid, history.Stats.Down)
	}
}

// A confirmed-down outbound needs consecutive successes (probation) before it
// is eligible again.
func TestApplyResultRecoveryNeedsConsecutiveSuccesses(t *testing.T) {
	m := newTestMonitoring(t, "a", "b")
	m.confirmDelay = time.Hour // keep confirmation probes out of the way

	succeed(m, "a", 120)
	succeed(m, "b", 150)
	fail(m, "a")
	succeed(m, "b", 150)
	fail(m, "a")
	if history, _ := stateOf(m, "a"); !history.Stats.Down {
		t.Fatal("expected a to be down")
	}
	succeed(m, "a", 110)
	if history, _ := stateOf(m, "a"); !history.Stats.Down || history.Delay != 110 {
		t.Fatalf("after 1 success: down=%v delay=%d, want still down with fresh delay", history.Stats.Down, history.Delay)
	}
	succeed(m, "a", 110)
	if history, _ := stateOf(m, "a"); history.Stats.Down {
		t.Fatal("after 2 successes: want recovered")
	}
}

// Real-traffic failures only raise suspicion and trigger a probe; the probe
// failing confirms the outage.
func TestReportFailureTriggersVerificationProbe(t *testing.T) {
	m := newTestMonitoring(t, "a", "b")
	m.confirmDelay = time.Hour

	succeed(m, "a", 120)
	drainPriority(m)
	m.ReportFailure("a")
	m.ReportFailure("a") // deduplicated until the probe reports back
	if got := drainPriority(m); len(got) != 1 || got[0] != "a" {
		t.Fatalf("priority probes = %v, want exactly one for a", got)
	}
	if history, _ := stateOf(m, "a"); history.Stats.Down || history.Delay != 120 {
		t.Fatalf("passive failure alone must not take a down: %+v", history)
	}

	succeed(m, "b", 150)
	fail(m, "a")
	if history, _ := stateOf(m, "a"); !history.Stats.Down {
		t.Fatal("verification probe failure after a traffic failure must confirm the outage")
	}
}

func TestEnqueueTaskRollsBackStateWhenQueueFull(t *testing.T) {
	const tag = "outbound-1"
	m := newTestMonitoring(t, tag)
	m.priorityQueue = make(chan *testTask) // unbuffered, always full
	m.normalQueue = make(chan *testTask)

	if m.enqueueTask(&testTask{outboundTag: tag, cycleID: 1, priority: true}) {
		t.Fatal("expected priority enqueue on full queue to fail")
	}
	if m.enqueueTask(&testTask{outboundTag: tag, cycleID: 1, priority: false}) {
		t.Fatal("expected normal enqueue on full queue to fail")
	}
	state := m.outbounds[tag]
	state.mu.Lock()
	queued, prioQueued, cycle := state.queued, state.priorityQueued, state.enqueuedCycle
	state.mu.Unlock()
	if queued || prioQueued || cycle != 0 {
		t.Fatalf("failed enqueue left dirty flags queued=%v prio=%v cycle=%d", queued, prioQueued, cycle)
	}
}

func TestExecuteTaskNotReadyDoesNotStrandRunStage(t *testing.T) {
	const tag = "not-ready"
	m := newTestMonitoring(t, tag)
	m.outbounds[tag].outbound.(*fakeOutbound).ready.Store(false)

	resultCh := make(chan testOutcome, 1)
	m.executeTask(&testTask{outboundTag: tag, cycleID: 1, resultCh: resultCh})

	select {
	case outcome := <-resultCh:
		if outcome.err == nil {
			t.Fatal("expected non-nil error for not-ready outbound")
		}
	case <-time.After(time.Second):
		t.Fatal("not-ready executeTask did not report outcome to resultCh")
	}
}

// skipURLTestOutbound mimics a split-tunnel WireGuard endpoint whose probe is
// a synthetic success that never touches the Internet.
type skipURLTestOutbound struct{ *fakeOutbound }

func (o skipURLTestOutbound) SkipURLTest() bool { return true }

func TestSyntheticSuccessIsNotNetworkEvidence(t *testing.T) {
	m := newTestMonitoring(t, "a")
	m.outbounds["split-wg"] = &outboundState{outbound: skipURLTestOutbound{newFakeOutbound("split-wg")}, groupTags: []string{}}
	m.confirmDelay = time.Hour

	succeed(m, "a", 120)
	succeed(m, "split-wg", 1) // synthetic success must not vouch for the network
	fail(m, "a")
	history, _ := stateOf(m, "a")
	if history.Stats.ConsecutiveFailures != 0 || len(history.Stats.Samples) != 1 {
		t.Fatalf("failure was attributed using a synthetic success: %+v", history.Stats)
	}
}
