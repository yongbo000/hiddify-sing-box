package group

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type stubOutbound struct {
	outbound.Adapter
}

func newStubOutbound(tag string) *stubOutbound {
	return &stubOutbound{
		Adapter: outbound.NewAdapter("stub", tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
	}
}

func (s *stubOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return nil, nil
}

func (s *stubOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, nil
}

func TestURLTestGroupSelectIgnoresMaxDelayWraparound(t *testing.T) {
	history := urltest.NewHistoryStorage()
	dead := newStubOutbound("dead-node")
	healthy := newStubOutbound("healthy-node")

	history.StoreURLTestHistory(dead.Tag(), &adapter.URLTestHistory{
		Time:  time.Now(),
		Delay: 65535,
	})
	history.StoreURLTestHistory(healthy.Tag(), &adapter.URLTestHistory{
		Time:  time.Now(),
		Delay: 120,
	})

	g := &URLTestGroup{
		ctx:       context.Background(),
		logger:    logger.NOP(),
		outbounds: []adapter.Outbound{dead, healthy},
		tolerance: 50,
		history:   history,
		close:     make(chan struct{}),
	}
	// Simulate the dead node previously being selected before its delay became 65535.
	g.selectedOutboundTCP.Store(dead)

	selected, exists := g.Select(N.NetworkTCP)
	if !exists || selected == nil {
		t.Fatal("expected a healthy outbound to be selected")
	}
	if selected.Tag() != healthy.Tag() {
		t.Fatalf("expected %q (120ms) to beat %q (65535ms), got %q", healthy.Tag(), dead.Tag(), selected.Tag())
	}

	// Zero delay must also be ignored as an invalid/untested measurement.
	history.StoreURLTestHistory(dead.Tag(), &adapter.URLTestHistory{
		Time:  time.Now(),
		Delay: 0,
	})
	g.selectedOutboundTCP.Store(dead)
	selected, exists = g.Select(N.NetworkTCP)
	if !exists || selected == nil || selected.Tag() != healthy.Tag() {
		t.Fatalf("expected %q to beat zero-delay outbound, got %v", healthy.Tag(), selected)
	}
}

// storeWindow publishes a stability window for tag: delay 0 means a failed probe.
func storeWindow(history *urltest.HistoryStorage, tag string, now time.Time, results ...uint16) {
	var stats *adapter.URLTestStats
	last := uint16(65535)
	for i, delay := range results {
		at := now.Add(time.Duration(i-len(results)) * time.Minute)
		ok := delay != 0
		stats = urltest.RecordProbe(stats, ok, delay, delay, at)
		if ok {
			last = delay
		} else {
			last = 65535
		}
	}
	if stats != nil && !stats.Down && last == 65535 {
		// a single trailing failure keeps the last good delay (suspicion)
		for i := len(results) - 1; i >= 0; i-- {
			if results[i] != 0 {
				last = results[i]
				break
			}
		}
	}
	history.StoreURLTestHistory(tag, &adapter.URLTestHistory{Time: now, Delay: last, Stats: stats})
}

func newPolicyGroup(history *urltest.HistoryStorage, outbounds ...adapter.Outbound) *URLTestGroup {
	return &URLTestGroup{
		ctx:            context.Background(),
		logger:         logger.NOP(),
		outbounds:      outbounds,
		tolerance:      50,
		history:        history,
		close:          make(chan struct{}),
		interruptGroup: interrupt.NewGroup(),
	}
}

func TestSelectPrefersStableOverFastButLossy(t *testing.T) {
	now := time.Now()
	history := urltest.NewHistoryStorage()
	lossy := newStubOutbound("fast-lossy")
	stable := newStubOutbound("slow-stable")
	storeWindow(history, lossy.Tag(), now, 80, 0, 85, 80, 0, 90, 80, 0, 82, 80)
	storeWindow(history, stable.Tag(), now, 150, 155, 150, 148, 152, 150, 151, 149, 150, 150)

	g := newPolicyGroup(history, lossy, stable)
	selected, ok := g.Select(N.NetworkTCP)
	if !ok || selected.Tag() != stable.Tag() {
		t.Fatalf("selected %v, want %q", selected, stable.Tag())
	}
}

func TestHealthyCurrentIsNotReplacedBySlightlyFasterNode(t *testing.T) {
	now := time.Now()
	history := urltest.NewHistoryStorage()
	current := newStubOutbound("current")
	faster := newStubOutbound("faster")
	storeWindow(history, current.Tag(), now, 150, 150, 150)
	storeWindow(history, faster.Tag(), now, 120, 120, 120) // 20% better: below the 30% bar

	g := newPolicyGroup(history, current, faster)
	g.selectedOutboundTCP.Store(current)
	g.lastSwitch = now.Add(-time.Hour)
	for i := 0; i < 3; i++ {
		storeWindow(history, faster.Tag(), now.Add(time.Duration(i+1)*time.Minute), 120, 120, 120)
		g.performUpdateCheck()
	}
	if got := g.selectedOutboundTCP.Load(); got != current {
		t.Fatalf("switched to %q, want to stay on %q", got.Tag(), current.Tag())
	}
}

func TestProactiveSwitchNeedsConfirmationAndDwell(t *testing.T) {
	now := time.Now()
	history := urltest.NewHistoryStorage()
	current := newStubOutbound("current")
	better := newStubOutbound("better")
	storeWindow(history, current.Tag(), now, 400, 400, 400)
	storeWindow(history, better.Tag(), now, 100, 100, 100)

	g := newPolicyGroup(history, current, better)
	g.selectedOutboundTCP.Store(current)
	g.selectedOutboundUDP.Store(current)

	// Within the dwell time: never switch proactively.
	g.lastSwitch = time.Now()
	g.performUpdateCheck()
	storeWindow(history, better.Tag(), now.Add(time.Minute), 100, 100, 100, 100)
	g.performUpdateCheck()
	if got := g.selectedOutboundTCP.Load(); got != current {
		t.Fatalf("switched to %q during the dwell time", got.Tag())
	}

	// Dwell elapsed: the first sighting only arms the switch...
	g.lastSwitch = time.Now().Add(-DefaultMinDwell - time.Minute)
	g.pendingTCP, g.pendingUDP = pendingSwitch{}, pendingSwitch{}
	g.performUpdateCheck()
	if got := g.selectedOutboundTCP.Load(); got != current {
		t.Fatal("switched on the first sighting, want confirmation by a newer probe round")
	}
	// ...and a newer probe round that still shows it clearly better confirms it.
	storeWindow(history, better.Tag(), now.Add(2*time.Minute), 100, 100, 100, 100, 100)
	g.performUpdateCheck()
	if got := g.selectedOutboundTCP.Load(); got != better {
		t.Fatalf("selected %q, want confirmed switch to %q", got.Tag(), better.Tag())
	}
}

func TestFailoverFromDownNodeIsImmediate(t *testing.T) {
	now := time.Now()
	history := urltest.NewHistoryStorage()
	current := newStubOutbound("current")
	backup := newStubOutbound("backup")
	storeWindow(history, current.Tag(), now, 100, 100, 0, 0) // confirmed down
	storeWindow(history, backup.Tag(), now, 300, 300, 300)

	g := newPolicyGroup(history, current, backup)
	g.selectedOutboundTCP.Store(current)
	g.lastSwitch = time.Now() // dwell must not delay a failover
	g.performUpdateCheck()
	if got := g.selectedOutboundTCP.Load(); got != backup {
		t.Fatalf("selected %q, want immediate failover to %q", got.Tag(), backup.Tag())
	}
}

func TestSingleFailureDoesNotSwitch(t *testing.T) {
	now := time.Now()
	history := urltest.NewHistoryStorage()
	current := newStubOutbound("current")
	other := newStubOutbound("other")
	// current: one transient failure in an otherwise long healthy window.
	storeWindow(history, current.Tag(), now, 100, 100, 100, 100, 100, 100, 100, 100, 100, 0)
	storeWindow(history, other.Tag(), now, 110, 110, 110)

	g := newPolicyGroup(history, current, other)
	g.selectedOutboundTCP.Store(current)
	g.lastSwitch = time.Now()
	g.performUpdateCheck()
	if got := g.selectedOutboundTCP.Load(); got != current {
		t.Fatalf("switched to %q after a single transient failure", got.Tag())
	}
}

func TestUnstableCurrentMovesToStableNode(t *testing.T) {
	now := time.Now()
	history := urltest.NewHistoryStorage()
	flaky := newStubOutbound("flaky")
	stable := newStubOutbound("stable")
	storeWindow(history, flaky.Tag(), now, 80, 0, 80, 80, 0, 80, 80)
	storeWindow(history, stable.Tag(), now, 200, 200, 200)

	g := newPolicyGroup(history, flaky, stable)
	g.selectedOutboundTCP.Store(flaky)
	g.lastSwitch = time.Now()
	g.performUpdateCheck()
	if got := g.selectedOutboundTCP.Load(); got != stable {
		t.Fatalf("selected %q, want move to stable node", got.Tag())
	}
}

func TestWarmupReplacesFirstResponderWithClearlyBetterNode(t *testing.T) {
	now := time.Now()
	history := urltest.NewHistoryStorage()
	first := newStubOutbound("first-responder")
	better := newStubOutbound("better")
	storeWindow(history, first.Tag(), now, 400)
	storeWindow(history, better.Tag(), now, 100)

	g := newPolicyGroup(history, first, better)
	g.startedAt = time.Now()
	g.selectedOutboundTCP.Store(first)
	g.lastSwitch = time.Now()
	g.performUpdateCheck()
	if got := g.selectedOutboundTCP.Load(); got != better {
		t.Fatalf("selected %q, want warm-up switch to %q", got.Tag(), better.Tag())
	}
}
