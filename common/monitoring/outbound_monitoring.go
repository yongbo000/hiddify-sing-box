package monitoring

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"

	"github.com/sagernet/sing/common/x/list"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/pause"
)

const TimeoutDelay uint16 = 65535

var _ adapter.ConnectionTracker = (*OutboundMonitoring)(nil)
var _ adapter.LifecycleService = (*OutboundMonitoring)(nil)
var _ adapter.InterfaceUpdateListener = (*OutboundMonitoring)(nil)

const (
	defaultWorkerCount    = 2
	defaultDebounceWindow = 500 * time.Millisecond
	defaultURLTestTimeout = 10 * time.Second
	defaultIdleTimeout    = 10 * time.Minute
	defaultInterval       = 5 * time.Minute
	defaultURLTest        = "https://www.gstatic.com/generate_204"

	// defaultConfirmDelay is how long to wait before re-probing an outbound
	// whose probe just failed, to confirm (or clear) the suspected outage.
	defaultConfirmDelay = 5 * time.Second

	// globalEvidenceWindow is how recent a success through another outbound
	// must be for a failure to be attributed to the failing node rather than
	// to the local network.
	globalEvidenceWindow = 30 * time.Second
)

// func RegisterService(registry *boxService.Registry) {
// 	boxService.Register[option.MonitoringOptions](registry, C.TypeOutboundMonitor, func(ctx context.Context, logger log.ContextLogger, tag string, options option.MonitoringOptions) (adapter.Service, error) {
// 		return NewOutboundMonitoring(ctx, logger, tag, options)
// 	})
// }

func Get(ctx context.Context) *OutboundMonitoring {
	return service.PtrFromContext[OutboundMonitoring](ctx)
}

// OutboundMonitoring orchestrates URL testing and traffic sampling for outbounds.
type OutboundMonitoring struct {
	endpointManager  adapter.EndpointManager
	outboundManager  adapter.OutboundManager
	logger           log.ContextLogger
	cache            adapter.CacheFile
	ctx              context.Context
	cancel           context.CancelFunc
	tag              string
	pause            pause.Manager
	pauseCallback    *list.Element[pause.Callback]
	started          bool
	urls             []string
	splitTunnelURL   string
	currentLinkIndex atomic.Uint32
	access           sync.Mutex
	idleTimeout      time.Duration
	lastActive       common.TypedValue[time.Time]
	workersRunning   atomic.Bool
	mainInterval     time.Duration
	debounceWindow   time.Duration
	urlTestTimeout   time.Duration
	workersCount     int
	history          adapter.URLTestHistoryStorage

	// testFn overrides the real URL tester. It is unexported and only set by
	// in-package tests; production always leaves it nil.
	testFn func(parent context.Context, tag string) (adapter.URLTestHistory, error)

	// ipLookupFn overrides the real exit-IP lookup. It is unexported and only
	// set by in-package tests; production always leaves it nil and falls back
	// to FetchIPInfo.
	ipLookupFn func(ctx context.Context, detour N.Dialer) (*adapter.IpInfo, error)

	mainTicker *time.Ticker

	priorityQueue chan *testTask
	normalQueue   chan *testTask

	outbounds map[string]*outboundState
	groups    map[string]*groupState

	cacheDirty atomic.Bool

	cycleSeq     uint64
	cycleRunning atomic.Bool

	// confirmDelay overrides defaultConfirmDelay (tests only).
	confirmDelay time.Duration

	// Long-term per-outbound health history (see health_log.go).
	health     *healthStore
	healthOnce sync.Once

	// Local-connectivity evidence, guarded by evidenceAccess.
	evidenceAccess  sync.Mutex
	lastSuccessAt   time.Time
	lastSuccessTag  string
	lastReferenceAt time.Time
	unattributed    map[string]struct{}

	workerWG    sync.WaitGroup
	schedulerWG sync.WaitGroup
	closerOnce  sync.Once
}

// InterfaceUpdated implements [adapter.InterfaceUpdateListener]: a network
// switch invalidates every cached latency so the cycle genuinely re-tests
// instead of skipping outbounds whose history is younger than mainInterval.
func (m *OutboundMonitoring) InterfaceUpdated() {
	for tag, state := range m.outbounds {
		if _, isGroup := m.groups[tag]; isGroup {
			continue
		}
		state.mu.Lock()
		state.invalid = true
		// Force the exit IP to be re-resolved after a network switch (WiFi <->
		// 5G). The currently displayed IP is intentionally kept in
		// state.history.IpInfo so the UI does not flicker to "unknown" while
		// the refresh probe is running.
		state.ipUpdatedAt = time.Time{}
		state.mu.Unlock()
	}
	m.startCycleOnce()
}

// Name implements [adapter.LifecycleService].
func (m *OutboundMonitoring) Name() string {
	return "outbound-monitoring"
}

func (m *OutboundMonitoring) OutboundsHistory(groupTag string) map[string]*adapter.URLTestHistory {

	histories := make(map[string]*adapter.URLTestHistory)

	grp, ok := m.groups[groupTag]
	if !ok {
		return histories
	}
	//m.logger.Debug("collecting history for group ", groupTag, " with ", len(grp.outbounds), " outbounds")
	for outboundTag := range grp.outbounds {
		histories[outboundTag] = m.getUrlTest(outboundTag)
		// m.logger.Error("checking history for outbound ", outboundTag)

	}
	return histories
}

func (m *OutboundMonitoring) getUrlTest(outboundTag string) *adapter.URLTestHistory {
	state, ok := m.outbounds[outboundTag]
	if !ok {
		return nil
	}

	if grp, ok := m.groups[outboundTag]; ok {
		realtag := RealTag(state.outbound)
		//m.logger.Debug("outbound ", outboundTag, " is a group, checking group ", grp.tag, " with real tag ", realtag)
		if realtag != "" && realtag != outboundTag {
			return m.getUrlTest(realtag)
		}

		return m.getMinGroupOutboundHistory(grp.tag)

	}
	state.mu.Lock()
	his := state.history
	his.Stats = state.history.Stats.Clone()
	his.IsFromCache = state.from_cache
	state.mu.Unlock()
	return &his

}

func (m *OutboundMonitoring) getMinGroupOutboundHistory(groupTag string) *adapter.URLTestHistory {
	grp, ok := m.groups[groupTag]
	if !ok {
		return nil
	}
	var minHis *adapter.URLTestHistory
	var minHisFromCache *adapter.URLTestHistory
	for outboundTag := range grp.outbounds {
		his := m.getUrlTest(outboundTag)
		if his == nil || his.Delay == 0 {
			continue
		}
		if !his.IsFromCache {
			if minHis == nil {
				minHis = his
			} else if his.Delay < minHis.Delay {
				minHis.Delay = his.Delay
				minHis.IpInfo = his.IpInfo
			} else if minHis.IpInfo == nil {
				minHis.IpInfo = his.IpInfo
			}
		} else {
			if minHisFromCache == nil {
				minHisFromCache = his
			} else if his.Delay < minHisFromCache.Delay {
				minHisFromCache.Delay = his.Delay
				minHisFromCache.IpInfo = his.IpInfo
			} else if minHisFromCache.IpInfo == nil {
				minHisFromCache.IpInfo = his.IpInfo
			}
		}
	}

	final := minHis
	if minHis == nil || minHis.Delay >= TimeoutDelay {
		final = minHisFromCache
	} else if minHisFromCache != nil && minHis.IpInfo == nil {
		final.IpInfo = minHisFromCache.IpInfo
	}

	return final

}

func (m *OutboundMonitoring) RoutedConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) net.Conn {
	m.Touch()
	return conn
}
func (m *OutboundMonitoring) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) N.PacketConn {
	m.Touch()
	return conn
}

// NewOutboundMonitoring creates and starts a monitoring instance.
func NewOutboundMonitoring(ctx context.Context, logger log.ContextLogger, options option.MonitoringOptions) (*OutboundMonitoring, error) {
	if options.Interval <= 0 {
		options.Interval = badoption.Duration(defaultInterval)
	}
	if options.Workers <= 0 {
		options.Workers = defaultWorkerCount
	}
	if options.URLTestTimeout <= 0 {
		options.URLTestTimeout = badoption.Duration(defaultURLTestTimeout)
	}
	if options.IdleTimeout <= 0 {
		options.IdleTimeout = badoption.Duration(defaultIdleTimeout)
	}
	if options.DebounceWindow <= 0 {
		options.DebounceWindow = badoption.Duration(defaultDebounceWindow)
	}

	cloned := append([]string(nil), options.URLs...)
	if len(cloned) == 0 {
		cloned = []string{defaultURLTest}
	}

	var history adapter.URLTestHistoryStorage
	if historyFromCtx := service.PtrFromContext[urltest.HistoryStorage](ctx); historyFromCtx != nil {
		history = historyFromCtx
	} else if clashServer := service.FromContext[adapter.ClashServer](ctx); clashServer != nil {
		history = clashServer.HistoryStorage()
	} else {
		history = urltest.NewHistoryStorage()
	}

	ctx, cancel := context.WithCancel(ctx)
	m := &OutboundMonitoring{
		ctx:             ctx,
		cancel:          cancel,
		urls:            cloned,
		splitTunnelURL:  strings.TrimSpace(options.SplitTunnelURL),
		pause:           service.FromContext[pause.Manager](ctx),
		started:         false,
		logger:          logger,
		outboundManager: service.FromContext[adapter.OutboundManager](ctx),
		endpointManager: service.FromContext[adapter.EndpointManager](ctx),

		history: history,

		mainInterval:   options.Interval.Build(),
		idleTimeout:    options.IdleTimeout.Build(),
		workersCount:   options.Workers,
		urlTestTimeout: options.URLTestTimeout.Build(),
		debounceWindow: options.DebounceWindow.Build(),

		priorityQueue: make(chan *testTask, 1000),
		normalQueue:   make(chan *testTask, 10000),
		outbounds:     make(map[string]*outboundState),
		groups:        make(map[string]*groupState),
	}

	return m, nil
}

func (m *OutboundMonitoring) Start(stage adapter.StartStage) error {
	m.logger.Info("starting outbound monitoring ", stage)
	switch stage {
	case adapter.StartStateInitialize:
		m.cache = service.FromContext[adapter.CacheFile](m.ctx)

		for _, outbound := range m.outboundManager.Outbounds() {
			// if _, ok := outbound.(adapter.OutboundGroup); !ok {
			m.outbounds[outbound.Tag()] = &outboundState{groupTags: []string{}, invalid: true, outbound: outbound, dependencies: outbound.Dependencies()}
			// }
			//m.logger.Info("registered outbound for monitoring: ", outbound.Tag())
		}
		for _, outbound := range m.endpointManager.Endpoints() {
			// if _, ok := outbound.(adapter.OutboundGroup); !ok {
			m.outbounds[outbound.Tag()] = &outboundState{groupTags: []string{}, invalid: true, outbound: outbound, dependencies: outbound.Dependencies()}
			// }
			//m.logger.Info("registered outbound for monitoring: ", outbound.Tag())
		}
		for tag, outbound := range m.outbounds {
			for _, dep := range outbound.dependencies {
				m.outbounds[dep].dependenciesInverse = append(m.outbounds[dep].dependenciesInverse, tag)
			}
		}

		m.logger.Info("registered ", len(m.outbounds), " outbounds for monitoring")
		grp := m.makeGroup("")
		for tag := range m.outbounds {
			grp.outbounds[tag] = struct{}{}
			m.outbounds[tag].groupTags = append(m.outbounds[tag].groupTags, "")
		}
		for _, outbound := range m.outboundManager.Outbounds() {
			if og, ok := outbound.(adapter.OutboundGroup); ok {
				groupTag := og.Tag()
				grp := m.makeGroup(groupTag)
				for _, tag := range og.All() {
					if _, exists := m.outbounds[tag]; !exists {
						return errors.New("outbound monitoring: outbound not found: " + tag + " in group " + groupTag)
					}
					grp.outbounds[tag] = struct{}{}
					m.outbounds[tag].groupTags = append(m.outbounds[tag].groupTags, groupTag)
				}

				//m.logger.Info("registered outbound group for monitoring: ", groupTag, " with ", len(og.All()), " outbounds")

			}
		}
		m.logger.Info("registered ", len(m.groups), " outbound groups for monitoring")
		m.loadHistory()
		m.loadHealth()
	case adapter.StartStatePostStart:
		for i := 0; i < m.workersCount; i++ {
			m.workerWG.Add(1)
			go m.workerLoop()
		}
		for groupTag := range m.groups {
			m.schedulerWG.Add(1)
			go m.groupNotifierLoop(m.groups[groupTag])
		}

		m.started = true
		m.Touch()
	}

	return nil
}

func (m *OutboundMonitoring) startTimerWorkers() {
	if !m.workersRunning.CompareAndSwap(false, true) {
		return
	}
	m.mainTicker = time.NewTicker(m.mainInterval)

	m.pauseCallback = pause.RegisterTicker(m.pause, m.mainTicker, m.mainInterval, nil)
	m.schedulerWG.Add(1)
	go m.scheduleLoop()
}
func (m *OutboundMonitoring) stopTimerWorkers() {
	if !m.workersRunning.CompareAndSwap(true, false) {
		return
	}
	m.mainTicker.Stop()
	m.mainTicker = nil
	if m.cacheDirty.Load() {
		m.saveHistory()
	}
	m.saveHealth(true)

	m.pause.UnregisterCallback(m.pauseCallback)
}

func (m *OutboundMonitoring) SignalChange(outboundTag string) error {
	if grp, ok := m.groups[outboundTag]; ok {
		select {
		case grp.notifyCh <- struct{}{}:
		default:
		}
		return nil
	}
	state := m.getState(outboundTag)
	if state == nil {
		return errors.New("outbound not registered")
	}
	for _, groupTag := range state.groupTags {
		if grp, ok := m.groups[groupTag]; ok {
			select {
			case grp.notifyCh <- struct{}{}:
			default:
			}
		}
	}
	return nil

}
func (m *OutboundMonitoring) TestNow(outboundTag string) error {
	m.testParents(outboundTag, true)
	return m.testNow(outboundTag, true)
}
func (m *OutboundMonitoring) testNow(outboundTag string, priority bool) error {
	m.logger.Info("testing outbound ", outboundTag, " with priority: ", priority)
	if grp, ok := m.groups[outboundTag]; ok {
		for tag := range grp.outbounds {
			m.testNow(tag, false)
		}
	} else {
		state := m.getState(outboundTag)
		if state == nil {
			return errors.New("outbound not registered")
		}

		task := &testTask{
			outboundTag: outboundTag,
			cycleID:     m.cycleSeq,
			priority:    priority,
		}

		if !m.enqueueTask(task) {
			// return errors.New("test already queued")
		}
	}
	return nil
}

func (m *OutboundMonitoring) testParents(outboundTag string, first bool) {
	state := m.getState(outboundTag)
	if state == nil {
		return
	}
	if _, ok := m.groups[outboundTag]; !ok && !first {
		m.logger.Info("testing outbound ", outboundTag)
		m.testNow(outboundTag, true)
	}
	for _, dep := range state.dependenciesInverse {
		m.logger.Info("testing parent outbound ", dep, " of ", outboundTag)
		m.testParents(dep, false)
	}
}

// InvalidateTest marks the cached test result as invalid so it will be retested.
func (m *OutboundMonitoring) InvalidateTest(outboundTag string) error {
	state := m.getState(outboundTag)
	if state == nil {
		return errors.New("outbound not registered")
	}
	state.mu.Lock()
	state.invalid = true
	state.mu.Unlock()

	m.enqueueTask(&testTask{
		outboundTag: outboundTag,
		cycleID:     m.cycleSeq,
		priority:    true,
	})

	return nil
}

func (m *OutboundMonitoring) SubscribeGroup(groupTag string) (observer <-chan GroupEvent, err error) {

	if g, ok := m.groups[groupTag]; ok {
		return g.observer.Subscribe(1), nil
	}
	return nil, E.New("group not found ", groupTag)
}
func (m *OutboundMonitoring) UnsubscribeGroup(groupTag string, observer <-chan GroupEvent) (err error) {
	if g, ok := m.groups[groupTag]; ok {
		g.observer.Unsubscribe(observer)
		return nil
	}
	return E.New("group not found ", groupTag)
}

func (m *OutboundMonitoring) Close() error {
	m.closerOnce.Do(func() {
		m.stopTimerWorkers()
		m.saveHealth(true)

		// close(m.priorityQueue)
		// close(m.normalQueue)
		for _, g := range m.groups {
			if g.observer != nil {
				g.observer.Close()
			}
		}
		m.cancel()
		m.workerWG.Wait()
		m.schedulerWG.Wait()

	})
	return nil
}

func (m *OutboundMonitoring) scheduleLoop() {
	m.logger.Info("outbound monitoring schedule loop started")
	m.startCycleOnce()
	ticker := m.mainTicker
	for {
		select {
		case <-m.ctx.Done():
			m.schedulerWG.Done()
			return
		case <-ticker.C:
			if time.Since(m.lastActive.Load()) > m.idleTimeout {
				m.schedulerWG.Done()
				m.stopTimerWorkers()
				return
			}
			m.startCycleOnce()
		}
	}
}

func (m *OutboundMonitoring) workerLoop() {

	defer m.workerWG.Done()
	for {

		select {
		case <-m.ctx.Done():
			return
		case task := <-m.priorityQueue:
			m.executeTask(task) //for prioritising tasks, we execute them immediately
		default:
			select {
			case <-m.ctx.Done():
				return
			case task := <-m.priorityQueue:
				m.executeTask(task)
			case task := <-m.normalQueue:
				m.executeTask(task)
			}
		}
	}
}

func (m *OutboundMonitoring) executeTask(task *testTask) {
	select {
	case <-m.ctx.Done():
		return
	default:
	}

	state := m.outbounds[task.outboundTag]
	if state == nil {
		return
	}

	// Atomically check-and-set the in-flight flag under the state lock. A task
	// that arrives while another probe for this outbound is running must not
	// start a duplicate (and must not clear the in-flight flag on return), so
	// the flag-clearing defer is installed only after this check.
	state.mu.Lock()
	if state.testing {
		history := state.history
		state.mu.Unlock()
		if task.resultCh != nil {
			select {
			case task.resultCh <- testOutcome{outboundTag: task.outboundTag, history: history, cycleID: task.cycleID, priority: task.priority}:
			case <-m.ctx.Done():
			default:
			}
		}
		return
	}
	state.testing = true
	state.queued = false
	state.priorityQueued = false
	state.enqueuedCycle = 0
	state.mu.Unlock()
	defer func() {
		state.mu.Lock()
		state.testing = false
		state.mu.Unlock()
	}()

	if !state.outbound.IsReady() {
		m.logger.Info("outbound ", task.outboundTag, " is not ready, skipping test")
		if task.resultCh != nil {
			select {
			case task.resultCh <- testOutcome{
				outboundTag: task.outboundTag,
				err:         errors.New("outbound not ready"),
				cycleID:     task.cycleID,
				priority:    task.priority,
			}:
			case <-m.ctx.Done():
			default:
			}
		}
		if task.notReadyRetries < 3 {
			retryTask := &testTask{
				outboundTag:     task.outboundTag,
				cycleID:         task.cycleID,
				priority:        task.priority,
				notReadyRetries: task.notReadyRetries + 1,
			}
			go func() {
				timer := time.NewTimer(3 * time.Second)
				select {
				case <-m.ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				m.enqueueTask(retryTask)
			}()
		}
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		test := m.testFn
		if test == nil {
			test = m.tester
		}
		delay, err := test(m.ctx, task.outboundTag)

		outcome := testOutcome{
			outboundTag: task.outboundTag,
			history:     delay,
			err:         err,
			cycleID:     task.cycleID,
			priority:    task.priority,
		}

		m.applyResult(outcome)
		if task.resultCh != nil {
			select {
			case task.resultCh <- outcome:
			case <-m.ctx.Done():
			default:
			}

		}
	}()
	select {
	case <-m.ctx.Done():
		return
	case <-done:
	}

}

// shouldSkipIPLookup reports whether the exit-IP lookup is pointless for an
// outbound: internal/hidden helpers, or outbounds that never carry proxied
// traffic (direct/block/dns).
func shouldSkipIPLookup(tag string, out adapter.Outbound) bool {
	if strings.Contains(tag, "§hide§") {
		return true
	}
	if out == nil {
		return true
	}
	switch out.Type() {
	case C.TypeDirect, C.TypeBlock, C.TypeDNS:
		return true
	}
	return false
}

func (m *OutboundMonitoring) tester(parent context.Context, tag string) (adapter.URLTestHistory, error) {
	out, ok := m.outbounds[tag]
	if !ok {
		return adapter.URLTestHistory{Delay: 0}, errors.New("outbound not registered")
	}

	idx := m.currentLinkIndex.Load()

	if skipper, ok := out.outbound.(interface{ SkipURLTest() bool }); ok && skipper.SkipURLTest() {
		var localIPInfo *adapter.IpInfo
		// A split-tunnel WireGuard endpoint cannot reach a public IP lookup
		// service; report its tunnel interface address instead of "unknown".
		if localIP, ok := out.outbound.(interface{ LocalIP() string }); ok {
			if ip := localIP.LocalIP(); ip != "" {
				localIPInfo = &adapter.IpInfo{IP: ip}
			}
		}
		if m.splitTunnelURL == "" {
			return adapter.URLTestHistory{Time: time.Now(), Delay: 1, IpInfo: localIPInfo}, nil
		}

		ctx, cancel := context.WithTimeout(parent, m.urlTestTimeout)
		defer cancel()

		delay, total, err := urltest.URLTestDetailed(ctx, m.splitTunnelURL, out.outbound)
		his := adapter.URLTestHistory{
			Time:       time.Now(),
			Delay:      delay,
			TotalDelay: total,
			IpInfo:     localIPInfo,
		}
		if err != nil || delay >= TimeoutDelay {
			his.Delay = TimeoutDelay
			m.logger.Warn("outbound ", tag, " split-tunnel URL test failed: ", err)
			return his, err
		}
		m.logger.Info("outbound ", tag, " split-tunnel probe (", his.Delay, "ms)")
		return his, nil
	}

	ctx, cancel := context.WithTimeout(parent, m.urlTestTimeout)
	defer cancel()

	delay, total, err := urltest.URLTestDetailed(ctx, m.urls[idx], out.outbound)

	his := adapter.URLTestHistory{
		Time:       time.Now(),
		Delay:      delay,
		TotalDelay: total,
	}
	if err != nil || delay >= TimeoutDelay {
		his.Delay = TimeoutDelay
		m.logger.Warn("outbound ", tag, " URL test failed: ", err)
		return his, err
	}
	select {
	case <-parent.Done():
		return his, parent.Err()
	default:
	}

	out.mu.Lock()
	needIP := out.history.IpInfo == nil ||
		out.history.IpInfo.IP == "" ||
		out.from_cache ||
		out.ipUpdatedAt.IsZero() ||
		time.Since(out.ipUpdatedAt) >= ipRefreshInterval
	out.mu.Unlock()

	if needIP && !shouldSkipIPLookup(tag, out.outbound) {
		lookupFn := m.ipLookupFn
		if lookupFn == nil {
			lookupFn = FetchIPInfo
		}
		ipCtx, ipCancel := context.WithTimeout(parent, ipLookupTotalTimeout)
		ipInfo, ipErr := lookupFn(ipCtx, out.outbound)
		ipCancel()
		if ipErr == nil && ipInfo != nil && ipInfo.IP != "" {
			his.IpInfo = ipInfo
			m.logger.Info("outbound ", tag, " , IP: ", ipInfo.IP, " (", his.Delay, "ms)")
		} else {
			// A failed lookup must never fail the latency probe: a healthy node
			// must keep its real delay instead of being clobbered with
			// TimeoutDelay.
			m.logger.Debug("outbound ", tag, " IP lookup skipped/failed: ", ipErr)
		}
	} else {
		m.logger.Info("outbound ", tag, " , IP: -          (", his.Delay, "ms)")
	}
	return his, nil
}

func (m *OutboundMonitoring) startCycleOnce() bool {
	if !m.cycleRunning.CompareAndSwap(false, true) {
		return false
	}
	go func() {
		defer m.cycleRunning.Store(false)
		m.logger.Info("starting regular outbound monitoring cycle")
		m.runCycle()
	}()
	return true
}

func (m *OutboundMonitoring) runCycle() {
	cycleID := atomic.AddUint64(&m.cycleSeq, 1)
	tags := m.collectCycleTargets()

	if len(tags) == 0 {
		return
	}
	defer func() {
		if m.cacheDirty.Swap(false) {
			m.saveHistory()
		}
		m.saveHealth(false)
	}()

	for idx, _ := range m.urls {
		outcomes := m.runStage(cycleID, tags)
		success := 0
		for _, result := range outcomes {
			if result.err == nil {
				success++
			}
		}
		if success > 0 || idx == len(m.urls)-1 {
			return
		}
		m.currentLinkIndex.Store((m.currentLinkIndex.Load() + 1) % uint32(len(m.urls)))
	}
}

func (m *OutboundMonitoring) runStage(cycleID uint64, tags []string) []testOutcome {
	resultCh := make(chan testOutcome, len(tags))

	expected := 0
	for _, tag := range tags {
		state := m.getState(tag)
		if state == nil {
			continue
		}

		task := &testTask{
			outboundTag: tag,
			cycleID:     cycleID,
			priority:    false,
			resultCh:    resultCh,
		}
		if m.enqueueTask(task) {
			expected++
		}

	}

	results := make([]testOutcome, 0, expected)
	if expected == 0 {
		return results
	}

	perTest := m.urlTestTimeout
	if perTest <= 0 {
		perTest = defaultURLTestTimeout
	}
	stageTimeout := perTest * time.Duration(expected+1)
	if stageTimeout < 30*time.Second {
		stageTimeout = 30 * time.Second
	} else if stageTimeout > 2*time.Minute {
		stageTimeout = 2 * time.Minute
	}
	stageTimer := time.NewTimer(stageTimeout)
	defer stageTimer.Stop()

	for expected > 0 {
		select {
		case <-m.ctx.Done():
			return results
		case <-stageTimer.C:
			m.logger.Warn("monitoring stage timed out with ", expected, " pending outcomes")
			return results
		case r := <-resultCh:
			results = append(results, r)
			expected--
		}
	}

	return results
}

func (m *OutboundMonitoring) enqueueTask(task *testTask) bool {

	select {
	case <-m.ctx.Done():
		return false
	default:
	}
	state, ok := m.outbounds[task.outboundTag]
	if !ok {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()

	// A probe is already running for this outbound: never launch a parallel
	// duplicate, regardless of which queue the new task targets.
	if state.testing {
		return false
	}
	if task.priority {
		if state.priorityQueued {
			return false
		}
		// Avoid double-enqueueing the same outbound across the two queues: a
		// normal test already pending is enough.
		if state.queued {
			return false
		}
		state.priorityQueued = true
	} else {
		if state.enqueuedCycle == task.cycleID {
			return false
		}
		if state.priorityQueued {
			return false
		}
		state.enqueuedCycle = task.cycleID
		state.queued = true
	}
	if task.priority {
		select {
		case m.priorityQueue <- task:
			return true
		default:
			state.priorityQueued = false
			return false
		}

	} else {
		select {
		case m.normalQueue <- task:
			return true
		default:
			state.queued = false
			state.enqueuedCycle = 0
			return false
		}
	}

}

func (m *OutboundMonitoring) applyResult(outcome testOutcome) *adapter.URLTestHistory {
	select {
	case <-m.ctx.Done():
		return nil
	default:
	}
	state, ok := m.outbounds[outcome.outboundTag]
	if !ok {
		return nil
	}
	// Follow-up probes touch other outbounds' locks: run them only after this
	// state's lock is released to avoid lock-order deadlocks between workers.
	var followUps []func()
	defer func() {
		for _, followUp := range followUps {
			followUp()
		}
	}()
	state.mu.Lock()
	defer state.mu.Unlock()

	state.queued = false
	state.priorityQueued = false
	state.enqueuedCycle = 0
	state.lastURL = outcome.url
	state.passiveFailurePending = false

	now := time.Now()
	succeeded := outcome.err == nil && outcome.history.Delay > 0 && outcome.history.Delay < TimeoutDelay
	prevValid := !state.from_cache && state.history.Delay > 0 && state.history.Delay < TimeoutDelay

	if succeeded {
		if m.countsAsNetworkEvidence(state) {
			pending := m.markGlobalSuccess(outcome.outboundTag, now)
			if len(pending) > 0 {
				followUps = append(followUps, func() {
					for _, tag := range pending {
						m.enqueueTask(&testTask{outboundTag: tag, cycleID: m.cycleSeqLoad(), priority: true})
					}
				})
			}
		}
		state.history.Stats = urltest.RecordProbe(state.history.Stats, true, outcome.history.Delay, outcome.history.TotalDelay, now)
		if m.countsAsNetworkEvidence(state) {
			m.recordHealth(outcome.outboundTag, now, true, outcome.history.Delay, outcome.history.TotalDelay)
		}
	} else if !m.hasRecentGlobalSuccess(outcome.outboundTag, now) {
		// No other outbound has proven the local network healthy recently:
		// this failure cannot be attributed to the node (phone offline, weak
		// signal, network switching). Do not count it; verify connectivity
		// through another outbound first and re-probe this one afterwards.
		m.markUnattributed(outcome.outboundTag)
		followUps = append(followUps, func() { m.probeReference(outcome.outboundTag, now) })
		if prevValid {
			state.invalid = false
			return &state.history
		}
		state.invalid = true
		state.history.Delay = TimeoutDelay
		state.history.TotalDelay = 0
		state.history.Time = now
		state.from_cache = false
		m.history.StoreURLTestHistory(outcome.outboundTag, &state.history)
		m.emitGroupEvent(state.groupTags)
		return &state.history
	} else {
		stats := urltest.RecordProbe(state.history.Stats, false, 0, 0, now)
		state.history.Stats = stats
		m.recordHealth(outcome.outboundTag, now, false, 0, 0)
		if !stats.Down {
			// Not yet confirmed: re-probe shortly so a real outage is
			// confirmed within seconds while one transient failure is absorbed.
			tag := outcome.outboundTag
			followUps = append(followUps, func() { m.scheduleConfirmProbe(tag) })
			if prevValid {
				// Keep the last good delay so the node is not dropped (and the
				// group does not flap) on a single transient failure.
				state.invalid = false
				m.cacheDirty.Store(true)
				m.history.StoreURLTestHistory(outcome.outboundTag, &state.history)
				m.emitGroupEvent(state.groupTags)
				return &state.history
			}
		}
	}

	state.invalid = !succeeded
	m.cacheDirty.Store(true)
	if succeeded {
		state.history.Delay = outcome.history.Delay
		state.history.TotalDelay = outcome.history.TotalDelay
	} else {
		state.history.Delay = TimeoutDelay
		state.history.TotalDelay = 0
	}
	state.history.Time = outcome.history.Time
	if state.history.Time.IsZero() {
		state.history.Time = now
	}
	state.from_cache = false
	if outcome.history.IpInfo != nil && outcome.history.IpInfo.IP != "" {
		state.history.IpInfo = outcome.history.IpInfo
		state.ipUpdatedAt = now
	}
	m.history.StoreURLTestHistory(outcome.outboundTag, &state.history)

	m.emitGroupEvent(state.groupTags)
	return &state.history
}

// countsAsNetworkEvidence reports whether a successful probe through this
// outbound proves the local network is healthy. Outbounds whose probe does
// not actually reach the Internet (split-tunnel WireGuard reporting a
// synthetic success, block/dns) must not vouch for connectivity.
func (m *OutboundMonitoring) countsAsNetworkEvidence(state *outboundState) bool {
	if state == nil || state.outbound == nil {
		return false
	}
	if skipper, ok := state.outbound.(interface{ SkipURLTest() bool }); ok && skipper.SkipURLTest() {
		return m.splitTunnelURL != ""
	}
	switch state.outbound.Type() {
	case C.TypeBlock, C.TypeDNS:
		return false
	}
	return true
}

// markGlobalSuccess records that the local network is healthy (a probe
// through tag succeeded) and returns the outbounds whose failures could not
// be attributed so far and must be re-probed now.
func (m *OutboundMonitoring) markGlobalSuccess(tag string, now time.Time) []string {
	m.evidenceAccess.Lock()
	defer m.evidenceAccess.Unlock()
	m.lastSuccessAt = now
	m.lastSuccessTag = tag
	if len(m.unattributed) == 0 {
		return nil
	}
	pending := make([]string, 0, len(m.unattributed))
	for pendingTag := range m.unattributed {
		if pendingTag != tag {
			pending = append(pending, pendingTag)
		}
	}
	m.unattributed = nil
	return pending
}

// hasRecentGlobalSuccess reports whether another outbound recently proved the
// local network healthy, so that a failure of tag is attributable to tag.
func (m *OutboundMonitoring) hasRecentGlobalSuccess(tag string, now time.Time) bool {
	m.evidenceAccess.Lock()
	defer m.evidenceAccess.Unlock()
	if m.lastSuccessAt.IsZero() || m.lastSuccessTag == tag {
		return false
	}
	return now.Sub(m.lastSuccessAt) <= globalEvidenceWindow
}

func (m *OutboundMonitoring) markUnattributed(tag string) {
	m.evidenceAccess.Lock()
	defer m.evidenceAccess.Unlock()
	if m.unattributed == nil {
		m.unattributed = make(map[string]struct{})
	}
	m.unattributed[tag] = struct{}{}
}

// probeReference probes one other outbound (the most recently healthy one)
// to tell a local network outage apart from a node failure. Rate limited so a
// long offline period does not turn into a probe storm.
func (m *OutboundMonitoring) probeReference(failedTag string, now time.Time) {
	m.evidenceAccess.Lock()
	if !m.lastReferenceAt.IsZero() && now.Sub(m.lastReferenceAt) < globalEvidenceWindow {
		m.evidenceAccess.Unlock()
		return
	}
	m.lastReferenceAt = now
	preferred := m.lastSuccessTag
	m.evidenceAccess.Unlock()

	reference := ""
	if preferred != "" && preferred != failedTag {
		if _, isGroup := m.groups[preferred]; !isGroup && m.countsAsNetworkEvidence(m.getState(preferred)) {
			reference = preferred
		}
	}
	if reference == "" {
		var bestScore uint32
		for tag, state := range m.outbounds {
			if tag == failedTag {
				continue
			}
			if _, isGroup := m.groups[tag]; isGroup {
				continue
			}
			if shouldSkipIPLookup(tag, state.outbound) || !m.countsAsNetworkEvidence(state) {
				continue
			}
			state.mu.Lock()
			history := state.history
			state.mu.Unlock()
			summary := urltest.Summarize(&history, now)
			if reference == "" || summary.Score < bestScore {
				reference = tag
				bestScore = summary.Score
			}
		}
	}
	if reference == "" {
		return
	}
	m.logger.Debug("verifying local connectivity through ", reference, " after ", failedTag, " failed")
	m.enqueueTask(&testTask{outboundTag: reference, cycleID: m.cycleSeqLoad(), priority: true})
}

// scheduleConfirmProbe re-probes an outbound shortly after a failed probe so a
// real outage is confirmed (FailureThreshold) within seconds, while a single
// transient failure is absorbed without switching nodes.
func (m *OutboundMonitoring) scheduleConfirmProbe(tag string) {
	delay := m.confirmDelay
	if delay <= 0 {
		delay = defaultConfirmDelay
	}
	go func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-m.ctx.Done():
			return
		case <-timer.C:
		}
		m.enqueueTask(&testTask{outboundTag: tag, cycleID: m.cycleSeqLoad(), priority: true})
	}()
}

func (m *OutboundMonitoring) cycleSeqLoad() uint64 {
	return atomic.LoadUint64(&m.cycleSeq)
}

// ReportFailure records a real-traffic failure (dial / listen error) on an
// outbound. It never removes the outbound by itself: it marks it suspicious
// and triggers an immediate probe; only a failed probe confirms the outage.
func (m *OutboundMonitoring) ReportFailure(tag string) {
	if _, isGroup := m.groups[tag]; isGroup {
		return
	}
	state := m.getState(tag)
	if state == nil {
		return
	}
	state.mu.Lock()
	if state.passiveFailurePending {
		state.mu.Unlock()
		return
	}
	if next := urltest.RecordPassiveFailure(state.history.Stats); next != nil {
		state.history.Stats = next
	}
	state.passiveFailurePending = true
	state.mu.Unlock()
	m.logger.Debug("outbound ", tag, " reported a traffic failure, probing")
	m.enqueueTask(&testTask{outboundTag: tag, cycleID: m.cycleSeqLoad(), priority: true})
}

func (m *OutboundMonitoring) collectCycleTargets() []string {

	tags := make([]string, 0, len(m.outbounds))

	delays := make(map[string]uint16, len(tags))

	for tag, state := range m.outbounds {
		if _, ok := m.groups[tag]; ok {
			continue
		}
		state.mu.Lock()
		if state.testing || state.queued || state.priorityQueued {
			state.mu.Unlock()
			continue
		}
		if state.invalid || time.Since(state.history.Time) >= m.mainInterval {
			tags = append(tags, tag)
			delays[tag] = state.history.Delay
		}
		state.mu.Unlock()
	}

	sort.SliceStable(tags, func(i, j int) bool {
		return delays[tags[i]] < delays[tags[j]]
	})
	return tags
}

func (m *OutboundMonitoring) makeGroup(tag string) *groupState {
	grp, ok := m.groups[tag]
	if ok {
		return grp
	}

	grp = &groupState{
		tag:       tag,
		outbounds: make(map[string]struct{}),
		observer:  NewBroadcaster[GroupEvent](m.ctx),
		notifyCh:  make(chan struct{}, 1),
	}
	m.groups[tag] = grp
	return grp
}

func (m *OutboundMonitoring) Touch() {
	if !m.started {
		return
	}
	m.access.Lock()
	defer m.access.Unlock()
	if m.mainTicker != nil {
		m.lastActive.Store(time.Now())
		return
	}
	m.startTimerWorkers()

}

func (m *OutboundMonitoring) emitGroupEvent(groupTags []string) {
	for _, groupTag := range groupTags {
		grp, ok := m.groups[groupTag]
		if !ok || grp.observer == nil {
			continue
		}

		select {
		case grp.notifyCh <- struct{}{}:
		default:
		}
	}
}

func (m *OutboundMonitoring) emitGroupEventThrottled(groupTag string, since time.Time) {

	grp, ok := m.groups[groupTag]
	if !ok || grp.observer == nil {
		return
	}
	tags := make([]string, 0, len(grp.outbounds))
	for tag := range grp.outbounds {
		state := m.outbounds[tag]
		if state == nil {
			continue
		}
		state.mu.Lock()
		if !state.history.Time.Before(since) {
			tags = append(tags, tag)
		}
		state.mu.Unlock()
	}
	grp.observer.Publish(GroupEvent{
		GroupTag: groupTag,
		From:     since,
		To:       time.Now(),
		tags:     tags,
	})
}

// func (m *OutboundMonitoring) OutboundsHistories() map[string]adapter.URLTestHistory {

//		histories := make(map[string]adapter.URLTestHistory)
//		outbounds := m.outbounds
//		for outboundTag, state := range outbounds {
//			state.mu.Lock()
//			histories[outboundTag] = state.history
//			state.mu.Unlock()
//		}
//		return histories
//	}
func RealTag(detour adapter.Outbound) string {
	if group, isGroup := detour.(adapter.OutboundGroup); isGroup {
		tag := group.Now()
		if tag != "" {
			return tag
		}
	}
	return detour.Tag()
}

func (m *OutboundMonitoring) groupNotifierLoop(grp *groupState) {

	defer m.schedulerWG.Done()

	var (
		timer   *time.Timer
		timerCh <-chan time.Time
		since   time.Time
	)

	for {
		select {
		case <-m.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-grp.notifyCh:
			// if !m.cacheDirty.Load() {
			// 	continue
			// }
			if timer == nil {
				timer = time.NewTimer(m.debounceWindow)
				timerCh = timer.C
			}
		case <-timerCh:
			m.emitGroupEventThrottled(grp.tag, since)
			since = time.Now()
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer = nil
			timerCh = nil
		}
	}
}

func (m *OutboundMonitoring) getState(tag string) *outboundState {
	return m.outbounds[tag]
}

type testTask struct {
	outboundTag     string
	cycleID         uint64
	priority        bool
	notReadyRetries int
	resultCh        chan<- testOutcome
}

type testOutcome struct {
	outboundTag string
	url         string
	history     adapter.URLTestHistory
	err         error
	cycleID     uint64
	priority    bool
}

type outboundState struct {
	mu sync.Mutex

	outbound            adapter.Outbound
	groupTags           []string
	dependenciesInverse []string
	dependencies        []string
	lastURL             string

	invalid        bool
	queued         bool
	priorityQueued bool
	testing        bool
	enqueuedCycle  uint64
	from_cache     bool

	// ipUpdatedAt is the last successful exit-IP refresh, used to throttle
	// lookups to ipRefreshInterval. Guarded by mu.
	ipUpdatedAt time.Time

	// passiveFailurePending is set when real traffic failed on this outbound
	// and a verification probe has not reported back yet. Guarded by mu.
	passiveFailurePending bool

	history adapter.URLTestHistory
}

type GroupEvent struct {
	GroupTag string
	From     time.Time
	To       time.Time
	tags     []string
}

type groupState struct {
	tag       string
	outbounds map[string]struct{}

	observer  *Broadcaster[GroupEvent]
	notifyCh  chan struct{}
	bestDelay uint16
}

type History struct {
	OutboundData map[string]*adapter.URLTestHistory `json:"outbound_data"`
}

func (m *OutboundMonitoring) saveHistory() error {
	if m.cache == nil {
		return nil
	}
	history := &History{
		OutboundData: make(map[string]*adapter.URLTestHistory),
	}
	for tag, state := range m.outbounds {
		state.mu.Lock()
		h := state.history
		h.Stats = state.history.Stats.Clone()
		state.mu.Unlock()
		history.OutboundData[tag] = &h
	}
	content, err := json.Marshal(history)
	if err != nil {
		m.logger.Error("failed to marshal outbound monitoring history: ", err)
		return err
	}
	m.cache.SaveBinary("outbound_monitoring_history", &adapter.SavedBinary{
		LastUpdated: time.Now(),
		Content:     content,
	})
	return nil
}
func (m *OutboundMonitoring) loadHistory() *History {
	history := &History{}
	if m.cache == nil {
		return history
	}
	saved := m.cache.LoadBinary("outbound_monitoring_history")
	if saved == nil {
		return history
	}
	err := json.Unmarshal(saved.Content, history)
	if err != nil {
		m.logger.Error("failed to unmarshal outbound monitoring history: ", err)
		return history
	}
	for tag, his := range history.OutboundData {
		if state, ok := m.outbounds[tag]; ok && his != nil {
			if _, ok := m.groups[tag]; ok {
				continue
			}
			if his.Delay >= TimeoutDelay {
				his.Delay = 0
			}
			state.mu.Lock()
			state.history = *his
			state.from_cache = true
			state.mu.Unlock()
		}
	}
	return history
}
