package group

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/batch"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

func RegisterURLTest(registry *outbound.Registry) {
	outbound.Register[option.URLTestOutboundOptions](registry, C.TypeURLTest, NewURLTest)
}

var _ adapter.OutboundGroup = (*URLTest)(nil)

type URLTest struct {
	outbound.Adapter
	ctx                          context.Context
	router                       adapter.Router
	outbound                     adapter.OutboundManager
	connection                   adapter.ConnectionManager
	logger                       log.ContextLogger
	tags                         []string
	link                         string
	interval                     time.Duration
	tolerance                    uint16
	idleTimeout                  time.Duration
	group                        *URLTestGroup
	interruptExternalConnections bool
}

func NewURLTest(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.URLTestOutboundOptions) (adapter.Outbound, error) {
	outbound := &URLTest{
		Adapter:                      outbound.NewAdapter(C.TypeURLTest, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.Outbounds),
		ctx:                          ctx,
		router:                       router,
		outbound:                     service.FromContext[adapter.OutboundManager](ctx),
		connection:                   service.FromContext[adapter.ConnectionManager](ctx),
		logger:                       logger,
		tags:                         options.Outbounds,
		link:                         options.URL,
		interval:                     time.Duration(options.Interval),
		tolerance:                    options.Tolerance,
		idleTimeout:                  time.Duration(options.IdleTimeout),
		interruptExternalConnections: options.InterruptExistConnections,
	}
	if len(outbound.tags) == 0 {
		return nil, E.New("missing tags")
	}
	return outbound, nil
}

func (s *URLTest) Start() error {
	outbounds := make([]adapter.Outbound, 0, len(s.tags))
	for i, tag := range s.tags {
		detour, loaded := s.outbound.Outbound(tag)
		if !loaded {
			return E.New("outbound ", i, " not found: ", tag)
		}
		outbounds = append(outbounds, detour)
	}
	group, err := NewURLTestGroup(s.ctx, s.outbound, s.logger, outbounds, s.link, s.interval, s.tolerance, s.idleTimeout, s.interruptExternalConnections)
	if err != nil {
		return err
	}
	s.group = group
	return nil
}

func (s *URLTest) PostStart() error {
	s.group.PostStart()
	return nil
}

func (s *URLTest) Close() error {
	return common.Close(
		common.PtrOrNil(s.group),
	)
}

func (s *URLTest) Now() string {
	if outbound := s.group.selectedOutboundTCP.Load(); outbound != nil {
		return outbound.Tag()
	} else if outbound := s.group.selectedOutboundUDP.Load(); outbound != nil {
		return outbound.Tag()
	}
	return ""
}

func (s *URLTest) All() []string {
	return s.tags
}

func (s *URLTest) URLTest(ctx context.Context) (map[string]uint16, error) {
	return s.group.URLTest(ctx)
}

func (s *URLTest) CheckOutbounds() {
	s.group.CheckOutbounds(true)
}

func (s *URLTest) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	s.group.Touch()
	var outbound adapter.Outbound
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		outbound = s.group.selectedOutboundTCP.Load()
	case N.NetworkUDP:
		outbound = s.group.selectedOutboundUDP.Load()
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	if outbound == nil {
		outbound, _ = s.group.Select(network)
	}
	if outbound == nil {
		return nil, E.New("missing supported outbound")
	}
	conn, err := outbound.DialContext(ctx, network, destination)
	if err == nil {
		return s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
	}
	s.logger.ErrorContext(ctx, err)
	s.group.reportFailure(ctx, outbound, err)
	return nil, err
}

func (s *URLTest) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	s.group.Touch()
	outbound := s.group.selectedOutboundUDP.Load()
	if outbound == nil {
		outbound, _ = s.group.Select(N.NetworkUDP)
	}
	if outbound == nil {
		return nil, E.New("missing supported outbound")
	}
	conn, err := outbound.ListenPacket(ctx, destination)
	if err == nil {
		return s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
	}
	s.logger.ErrorContext(ctx, err)
	s.group.reportFailure(ctx, outbound, err)
	return nil, err
}

func (s *URLTest) NewConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = interrupt.ContextWithIsExternalConnection(ctx)
	s.connection.NewConnection(ctx, s, conn, metadata, onClose)
}

func (s *URLTest) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = interrupt.ContextWithIsExternalConnection(ctx)
	s.connection.NewPacketConnection(ctx, s, conn, metadata, onClose)
}

func (s *URLTest) NewDirectRouteConnection(metadata adapter.InboundContext, routeContext tun.DirectRouteContext, timeout time.Duration) (tun.DirectRouteDestination, error) {
	s.group.Touch()
	selected := s.group.selectedOutboundTCP.Load()
	if selected == nil {
		selected, _ = s.group.Select(N.NetworkTCP)
	}
	if selected == nil {
		return nil, E.New("missing supported outbound")
	}
	if !common.Contains(selected.Network(), metadata.Network) {
		return nil, E.New(metadata.Network, " is not supported by outbound: ", selected.Tag())
	}
	return selected.(adapter.DirectRouteOutbound).NewDirectRouteConnection(metadata, routeContext, timeout)
}

type URLTestGroup struct {
	ctx                          context.Context
	router                       adapter.Router
	outbound                     adapter.OutboundManager
	pause                        pause.Manager
	pauseCallback                *list.Element[pause.Callback]
	logger                       log.Logger
	outbounds                    []adapter.Outbound
	link                         string
	interval                     time.Duration
	tolerance                    uint16
	idleTimeout                  time.Duration
	history                      adapter.URLTestHistoryStorage
	checking                     atomic.Bool
	selectedOutboundTCP          common.TypedValue[adapter.Outbound]
	selectedOutboundUDP          common.TypedValue[adapter.Outbound]
	interruptGroup               *interrupt.Group
	interruptExternalConnections bool
	access                       sync.Mutex
	ticker                       *time.Ticker
	close                        chan struct{}
	closeOnce                    sync.Once
	started                      bool
	monitorDriven                bool
	lastActive                   common.TypedValue[time.Time]

	// Stability-first switching state, guarded by selectionAccess.
	selectionAccess sync.Mutex
	lastSwitch      time.Time
	startedAt       time.Time
	pendingTCP      pendingSwitch
	pendingUDP      pendingSwitch
	// minDwell overrides DefaultMinDwell (tests only).
	minDwell time.Duration
}

// DefaultMinDwell is the minimal time a healthy selected outbound is kept
// before the group proactively moves to a better one. Failover from a
// confirmed-down or unstable outbound is never delayed by it.
const DefaultMinDwell = 15 * time.Minute

// selectionWarmup: right after start, probe results arrive one by one and
// the first responder is selected by default. During this window a clearly
// better stable outbound may replace it without dwell/confirmation.
const selectionWarmup = time.Minute

// proactiveImprovementPercent: a healthy outbound is only replaced by a
// candidate whose stability score is at least this much better (lower).
const proactiveImprovementPercent = 30

// pendingSwitch tracks a proactive switch candidate until it is confirmed by
// a newer probe round.
type pendingSwitch struct {
	tag       string
	firstSeen int64
}

func NewURLTestGroup(ctx context.Context, outboundManager adapter.OutboundManager, logger log.Logger, outbounds []adapter.Outbound, link string, interval time.Duration, tolerance uint16, idleTimeout time.Duration, interruptExternalConnections bool) (*URLTestGroup, error) {
	if interval == 0 {
		interval = C.DefaultURLTestInterval
	}
	if tolerance == 0 {
		tolerance = 50
	}
	if idleTimeout == 0 {
		idleTimeout = C.DefaultURLTestIdleTimeout
	}
	if interval > idleTimeout {
		return nil, E.New("interval must be less or equal than idle_timeout")
	}
	var history adapter.URLTestHistoryStorage
	if historyFromCtx := service.PtrFromContext[urltest.HistoryStorage](ctx); historyFromCtx != nil {
		history = historyFromCtx
	} else if clashServer := service.FromContext[adapter.ClashServer](ctx); clashServer != nil {
		history = clashServer.HistoryStorage()
	} else {
		history = urltest.NewHistoryStorage()
	}
	return &URLTestGroup{
		ctx:                          ctx,
		outbound:                     outboundManager,
		logger:                       logger,
		outbounds:                    outbounds,
		link:                         link,
		interval:                     interval,
		tolerance:                    tolerance,
		idleTimeout:                  idleTimeout,
		history:                      history,
		close:                        make(chan struct{}),
		pause:                        service.FromContext[pause.Manager](ctx),
		interruptGroup:               interrupt.NewGroup(),
		interruptExternalConnections: interruptExternalConnections,
	}, nil
}

func (g *URLTestGroup) PostStart() {
	g.access.Lock()
	g.started = true
	g.lastActive.Store(time.Now())
	g.selectionAccess.Lock()
	g.startedAt = time.Now()
	g.selectionAccess.Unlock()
	monitor := monitoring.Get(g.ctx)
	if monitor != nil {
		g.monitorDriven = true
	}
	g.access.Unlock()

	if monitor != nil {
		// Consolidate periodic probing into OutboundMonitoring: avoid launching
		// a duplicate URLTest sweep while keeping lowest-latency selection synced
		// to shared HistoryStorage updates.
		g.performUpdateCheck()
		if ch, err := monitor.SubscribeGroup(""); err == nil {
			go func() {
				defer monitor.UnsubscribeGroup("", ch)
				for {
					select {
					case <-g.close:
						return
					case <-g.ctx.Done():
						return
					case _, ok := <-ch:
						if !ok {
							return
						}
						g.performUpdateCheck()
					}
				}
			}()
		}
		return
	}
	go g.CheckOutbounds(false)
}

func (g *URLTestGroup) Touch() {
	if !g.started {
		return
	}
	g.access.Lock()
	defer g.access.Unlock()
	if g.monitorDriven {
		g.lastActive.Store(time.Now())
		return
	}
	if g.ticker != nil {
		g.lastActive.Store(time.Now())
		return
	}
	g.ticker = time.NewTicker(g.interval)
	go g.loopCheck()
	g.pauseCallback = pause.RegisterTicker(g.pause, g.ticker, g.interval, nil)
}

func (g *URLTestGroup) Close() error {
	g.access.Lock()
	defer g.access.Unlock()
	g.closeOnce.Do(func() {
		close(g.close)
	})
	if g.ticker == nil {
		return nil
	}
	g.ticker.Stop()
	g.pause.UnregisterCallback(g.pauseCallback)
	g.ticker = nil
	g.pauseCallback = nil
	return nil
}

// Select returns the best outbound for network under the stability-first
// policy, ignoring the current selection. The boolean reports whether the
// choice is backed by a usable measurement.
func (g *URLTestGroup) Select(network string) (adapter.Outbound, bool) {
	best, _, ok := g.best(network, time.Now())
	if best != nil {
		return best, ok
	}
	for _, detour := range g.outbounds {
		if common.Contains(detour.Network(), network) {
			return detour, false
		}
	}
	return nil, false
}

func (g *URLTestGroup) summarize(detour adapter.Outbound, now time.Time) urltest.StabilitySummary {
	return urltest.Summarize(g.history.LoadURLTestHistory(RealTag(detour)), now)
}

// best picks, by stability score (median delay + jitter + failure penalty):
//  1. outbounds eligible under the stability policy (not down, success rate
//     over the window >= MinSuccessRate);
//  2. otherwise usable outbounds that are not confirmed down;
//  3. otherwise any outbound with a usable latest delay (incl. probation).
func (g *URLTestGroup) best(network string, now time.Time) (adapter.Outbound, urltest.StabilitySummary, bool) {
	var (
		bestOut  [3]adapter.Outbound
		bestSum  [3]urltest.StabilitySummary
		bestSeen [3]bool
	)
	for _, detour := range g.outbounds {
		if !common.Contains(detour.Network(), network) {
			continue
		}
		summary := g.summarize(detour, now)
		if !summary.Valid {
			continue
		}
		tier := 2
		if summary.Eligible {
			tier = 0
		} else if !summary.Down {
			tier = 1
		}
		if !bestSeen[tier] || summary.Score < bestSum[tier].Score {
			bestOut[tier], bestSum[tier], bestSeen[tier] = detour, summary, true
		}
	}
	for tier := range bestOut {
		if bestSeen[tier] {
			return bestOut[tier], bestSum[tier], true
		}
	}
	return nil, urltest.StabilitySummary{}, false
}

// clearlyBetter reports whether candidate beats current by both the absolute
// tolerance and the relative proactive improvement threshold.
func clearlyBetter(candidate, current urltest.StabilitySummary, tolerance uint16) bool {
	if uint64(candidate.Score)+uint64(tolerance) > uint64(current.Score) {
		return false
	}
	return uint64(candidate.Score)*100 <= uint64(current.Score)*(100-proactiveImprovementPercent)
}

func (g *URLTestGroup) dwellElapsed(now time.Time) bool {
	dwell := g.minDwell
	if dwell <= 0 {
		dwell = DefaultMinDwell
	}
	return g.lastSwitch.IsZero() || now.Sub(g.lastSwitch) >= dwell
}

// decide returns the outbound to switch to (nil = keep current) and whether
// it replaces an existing selection.
func (g *URLTestGroup) decide(network string, current adapter.Outbound, pending *pendingSwitch, now time.Time) (adapter.Outbound, bool) {
	best, bestSum, ok := g.best(network, now)
	if current == nil {
		*pending = pendingSwitch{}
		if best == nil {
			best, _ = g.Select(network)
		}
		return best, false
	}
	if !ok || best == nil || best == current {
		*pending = pendingSwitch{}
		return nil, false
	}
	curSum := g.summarize(current, now)

	// Failover: the current outbound is confirmed down or has no usable
	// measurement. Never delayed by the dwell time.
	if !curSum.Valid || curSum.Down {
		*pending = pendingSwitch{}
		return best, true
	}

	// The current outbound still answers but is unstable (success rate below
	// the threshold): move to a stable one right away.
	if !curSum.Eligible {
		if bestSum.Eligible {
			*pending = pendingSwitch{}
			return best, true
		}
		// Everything is unstable: avoid churning between bad nodes.
		if clearlyBetter(bestSum, curSum, g.tolerance) && g.dwellElapsed(now) {
			*pending = pendingSwitch{}
			return best, true
		}
		return nil, false
	}

	// The current outbound is healthy: only move proactively to a stable,
	// clearly better candidate, confirmed by a newer probe round, and only
	// after the minimal dwell time.
	if !bestSum.Eligible || !clearlyBetter(bestSum, curSum, g.tolerance) {
		*pending = pendingSwitch{}
		return nil, false
	}
	if !g.startedAt.IsZero() && now.Sub(g.startedAt) < selectionWarmup {
		*pending = pendingSwitch{}
		return best, true
	}
	if pending.tag != best.Tag() {
		*pending = pendingSwitch{tag: best.Tag(), firstSeen: bestSum.LastSampleAt}
		return nil, false
	}
	if bestSum.LastSampleAt <= pending.firstSeen || !g.dwellElapsed(now) {
		return nil, false
	}
	*pending = pendingSwitch{}
	return best, true
}

// reportFailure forwards a real-traffic failure to the monitoring service,
// which verifies it with a probe instead of dropping the outbound outright.
func (g *URLTestGroup) reportFailure(ctx context.Context, detour adapter.Outbound, err error) {
	if errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return
	}
	if g.monitorDriven {
		if monitor := monitoring.Get(g.ctx); monitor != nil {
			monitor.ReportFailure(RealTag(detour))
			return
		}
	}
	g.history.DeleteURLTestHistory(detour.Tag())
}

func (g *URLTestGroup) loopCheck() {
	if time.Since(g.lastActive.Load()) > g.interval {
		g.lastActive.Store(time.Now())
		g.CheckOutbounds(false)
	}
	for {
		select {
		case <-g.close:
			return
		case <-g.ticker.C:
		}
		if time.Since(g.lastActive.Load()) > g.idleTimeout {
			g.access.Lock()
			g.ticker.Stop()
			g.ticker = nil
			g.pause.UnregisterCallback(g.pauseCallback)
			g.pauseCallback = nil
			g.access.Unlock()
			return
		}
		g.CheckOutbounds(false)
	}
}

func (g *URLTestGroup) CheckOutbounds(force bool) {
	_, _ = g.urlTest(g.ctx, force)
}

func (g *URLTestGroup) URLTest(ctx context.Context) (map[string]uint16, error) {
	return g.urlTest(ctx, false)
}

func (g *URLTestGroup) urlTest(ctx context.Context, force bool) (map[string]uint16, error) {
	result := make(map[string]uint16)
	if g.checking.Swap(true) {
		return result, nil
	}
	defer g.checking.Store(false)
	b, _ := batch.New(ctx, batch.WithConcurrencyNum[any](10))
	checked := make(map[string]bool)
	var resultAccess sync.Mutex
	for _, detour := range g.outbounds {
		tag := detour.Tag()
		realTag := RealTag(detour)
		if checked[realTag] {
			continue
		}
		history := g.history.LoadURLTestHistory(realTag)
		if !force && history != nil && time.Since(history.Time) < g.interval {
			continue
		}
		checked[realTag] = true
		p, loaded := g.outbound.Outbound(realTag)
		if !loaded {
			continue
		}
		b.Go(realTag, func() (any, error) {
			testCtx, cancel := context.WithTimeout(g.ctx, C.TCPTimeout)
			defer cancel()
			t, err := urltest.URLTest(testCtx, g.link, p)
			if err != nil {
				g.logger.Debug("outbound ", tag, " unavailable: ", err)
				g.history.DeleteURLTestHistory(realTag)
			} else {
				g.logger.Debug("outbound ", tag, " available: ", t, "ms")
				g.history.StoreURLTestHistory(realTag, &adapter.URLTestHistory{
					Time:  time.Now(),
					Delay: t,
				})
				resultAccess.Lock()
				result[tag] = t
				resultAccess.Unlock()
			}
			return nil, nil
		})
	}
	b.Wait()
	g.performUpdateCheck()
	return result, nil
}

func (g *URLTestGroup) performUpdateCheck() {
	g.selectionAccess.Lock()
	defer g.selectionAccess.Unlock()
	now := time.Now()
	var updated, selected bool
	currentTCP := g.selectedOutboundTCP.Load()
	if next, replaced := g.decide(N.NetworkTCP, currentTCP, &g.pendingTCP, now); next != nil && next != currentTCP {
		if replaced {
			g.logger.Info("switching outbound (tcp): ", tagOf(currentTCP), " -> ", next.Tag())
			updated = true
		}
		selected = true
		g.selectedOutboundTCP.Store(next)
	}
	currentUDP := g.selectedOutboundUDP.Load()
	if next, replaced := g.decide(N.NetworkUDP, currentUDP, &g.pendingUDP, now); next != nil && next != currentUDP {
		if replaced {
			g.logger.Info("switching outbound (udp): ", tagOf(currentUDP), " -> ", next.Tag())
			updated = true
		}
		selected = true
		g.selectedOutboundUDP.Store(next)
	}
	if updated || (selected && g.lastSwitch.IsZero()) {
		g.lastSwitch = now
	}
	if updated {
		g.interruptGroup.Interrupt(g.interruptExternalConnections)
	}
}

func tagOf(detour adapter.Outbound) string {
	if detour == nil {
		return "<none>"
	}
	return detour.Tag()
}
