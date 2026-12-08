package wireguard

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing-box/transport/wireguard"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

var _ adapter.OutboundWithPreferredRoutes = (*Endpoint)(nil)
var _ adapter.InterfaceUpdateListener = (*Endpoint)(nil)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.WireGuardEndpointOptions](registry, C.TypeWireGuard, NewEndpoint)
}

type Endpoint struct {
	endpoint.Adapter
	ctx            context.Context
	router         adapter.Router
	dnsRouter      adapter.DNSRouter
	logger         logger.ContextLogger
	localAddresses []netip.Prefix
	endpoint       *wireguard.Endpoint
	started        atomic.Bool
	fullRange      bool
}

// hasFullRangeAllowedIPs reports whether any peer covers the whole IPv4 or the
// whole IPv6 Internet, i.e. a full-tunnel configuration. A route is considered
// full-range when it contains a /0 prefix or both /1 halves of a family.
func hasFullRangeAllowedIPs(peers []option.WireGuardPeer) bool {
	var (
		ipv4HalfLow  bool
		ipv4HalfHigh bool
		ipv6HalfLow  bool
		ipv6HalfHigh bool
	)
	for _, peer := range peers {
		for _, allowedIP := range peer.AllowedIPs {
			if !allowedIP.IsValid() {
				continue
			}
			addr := allowedIP.Addr().Unmap()
			bits := allowedIP.Bits()
			if addr.Is4() && bits == 0 {
				return true
			}
			if addr.Is6() && bits == 0 {
				return true
			}
			switch {
			case addr == netip.MustParseAddr("0.0.0.0") && bits == 1:
				ipv4HalfLow = true
			case addr == netip.MustParseAddr("128.0.0.0") && bits == 1:
				ipv4HalfHigh = true
			case addr == netip.IPv6Unspecified() && bits == 1:
				ipv6HalfLow = true
			case addr == netip.MustParseAddr("8000::") && bits == 1:
				ipv6HalfHigh = true
			}
		}
	}
	return (ipv4HalfLow && ipv4HalfHigh) || (ipv6HalfLow && ipv6HalfHigh)
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.WireGuardEndpointOptions) (adapter.Endpoint, error) {
	fullRange := hasFullRangeAllowedIPs(options.Peers)
	ep := &Endpoint{
		Adapter:        endpoint.NewAdapterWithDialerOptions(C.TypeWireGuard, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
		ctx:            ctx,
		router:         router,
		dnsRouter:      service.FromContext[adapter.DNSRouter](ctx),
		logger:         logger,
		localAddresses: options.Address,
		fullRange:      fullRange,
	}
	if options.Detour != "" && options.ListenPort != 0 {
		return nil, E.New("`listen_port` is conflict with `detour`")
	}
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context: ctx,
		Options: options.DialerOptions,
		RemoteIsDomain: common.Any(options.Peers, func(it option.WireGuardPeer) bool {
			return !M.ParseAddr(it.Address).IsValid()
		}),
		ResolverOnDetour: true,
	})
	if err != nil {
		return nil, err
	}
	var udpTimeout time.Duration
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	} else {
		udpTimeout = C.UDPTimeout
	}

	wgEndpoint, err := wireguard.NewEndpoint(wireguard.EndpointOptions{
		Context:    ctx,
		Logger:     logger,
		System:     options.System,
		Handler:    ep,
		UDPTimeout: udpTimeout,
		Dialer:     outboundDialer,
		CreateDialer: func(interfaceName string) N.Dialer {
			return common.Must1(dialer.NewDefault(ctx, option.DialerOptions{
				BindInterface: interfaceName,
			}))
		},
		Name:       options.Name,
		MTU:        options.MTU,
		Address:    options.Address,
		PrivateKey: options.PrivateKey,
		ListenPort: options.ListenPort,
		ResolvePeer: func(domain string) (netip.Addr, error) {
			endpointAddresses, lookupErr := ep.dnsRouter.Lookup(ctx, domain, outboundDialer.(dialer.ResolveDialer).QueryOptions())
			if lookupErr != nil {
				return netip.Addr{}, lookupErr
			}
			return endpointAddresses[0], nil
		},
		Peers:                      common.Map(options.Peers, peerOptionsFromOption),
		Workers:                    options.Workers,
		PreallocatedBuffersPerPool: options.PreallocatedBuffersPerPool,
		DisablePauses:              options.DisablePauses,
		Noise:                      options.Noise,
	})
	if err != nil {
		return nil, err
	}
	ep.endpoint = wgEndpoint
	return ep, nil
}

// defaultPersistentKeepalive is used for client peers with an explicit remote
// endpoint and no configured keepalive: without it, mobile CGNAT mappings
// expire after 30-60s of idling and the tunnel silently blackholes until the
// next handshake timeout.
const defaultPersistentKeepalive uint16 = 25

func peerOptionsFromOption(it option.WireGuardPeer) wireguard.PeerOptions {
	keepaliveInterval := it.PersistentKeepaliveInterval
	if keepaliveInterval == 0 && it.Address != "" && it.Port != 0 {
		keepaliveInterval = defaultPersistentKeepalive
	}
	return wireguard.PeerOptions{
		Endpoint:                    M.ParseSocksaddrHostPort(it.Address, it.Port),
		PublicKey:                   it.PublicKey,
		PreSharedKey:                it.PreSharedKey,
		AllowedIPs:                  it.AllowedIPs,
		PersistentKeepaliveInterval: keepaliveInterval,
		Reserved:                    it.Reserved,
	}
}

func (w *Endpoint) Start(stage adapter.StartStage) error {
	switch stage {
	case adapter.StartStateStart:
		return w.endpoint.Start(false)
	case adapter.StartStatePostStart:
		// Start (and fully initialize the underlying device) before the
		// readiness probe starts dialing through the endpoint.
		if err := w.endpoint.Start(true); err != nil {
			return err
		}
		if !w.fullRange {
			// A split-tunnel endpoint can never pass the Internet readiness
			// probe below; mark it ready immediately so OutboundMonitoring does
			// not sit through a 3s "not ready" retry before its first test.
			w.started.Store(true)
		}
		go w.readyChecker()
		return nil
	}
	return nil
}
func (w *Endpoint) readyChecker() {
	if !w.fullRange {
		// With a restricted AllowedIPs set (split tunnel), probing https://1.1.1.1
		// through the tunnel can never succeed; mark the endpoint ready directly.
		w.started.Store(true)
		if monitor := monitoring.Get(w.ctx); monitor != nil {
			monitor.TestNow(w.Tag())
		}
		return
	}

	probeURLs := []string{"https://1.1.1.1", "https://www.gstatic.com/generate_204"}
	for i := 0; i < 30; i++ {
		if i > 0 {
			timer := time.NewTimer(time.Second)
			select {
			case <-w.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		ctx, cancel := context.WithTimeout(w.ctx, time.Second*5)
		probeURL := probeURLs[i%len(probeURLs)]
		res, err := urltest.URLTest(ctx, probeURL, w)
		cancel()
		if res > 0 && res < 20000 && err == nil {
			w.started.Store(true)
			if monitor := monitoring.Get(w.ctx); monitor != nil {
				monitor.TestNow(w.Tag())
			}
			return
		}
	}

}

// LocalIP returns the endpoint's own tunnel interface address, preferring
// IPv4. Split-tunnel endpoints cannot reach an Internet IP echo service, so
// this is what the UI shows as their "exit" address.
func (w *Endpoint) LocalIP() string {
	var ipv6 string
	for _, prefix := range w.localAddresses {
		if !prefix.IsValid() {
			continue
		}
		addr := prefix.Addr().Unmap()
		if !addr.IsValid() {
			continue
		}
		if addr.Is4() {
			return addr.String()
		}
		if ipv6 == "" {
			ipv6 = addr.String()
		}
	}
	return ipv6
}
func (w *Endpoint) IsReady() bool {
	return w.started.Load()
}

// InterfaceUpdated implements [adapter.InterfaceUpdateListener]: it lets the
// underlying transport re-bind its sockets and re-resolve domain peers after
// a network switch.
func (w *Endpoint) InterfaceUpdated() {
	if w.endpoint != nil {
		w.endpoint.InterfaceUpdated()
	}
}

// SkipURLTest reports that the generic URL test (dialing an Internet URL
// through the tunnel) is meaningless for this endpoint: with a restricted
// AllowedIPs set (split tunnel) the test target is never routed through the
// tunnel, so the test can never succeed.
func (w *Endpoint) SkipURLTest() bool {
	return !w.fullRange
}

func (w *Endpoint) Close() error {
	return w.endpoint.Close()
}

func (w *Endpoint) PrepareConnection(network string, source M.Socksaddr, destination M.Socksaddr, routeContext tun.DirectRouteContext, timeout time.Duration) (tun.DirectRouteDestination, error) {
	var ipVersion uint8
	if !destination.IsIPv6() {
		ipVersion = 4
	} else {
		ipVersion = 6
	}
	routeDestination, err := w.router.PreMatch(adapter.InboundContext{
		Inbound:     w.Tag(),
		InboundType: w.Type(),
		IPVersion:   ipVersion,
		Network:     network,
		Source:      source,
		Destination: destination,
	}, routeContext, timeout, false)
	if err != nil {
		switch {
		case rule.IsBypassed(err):
			err = nil
		case rule.IsRejected(err):
			w.logger.Trace("reject ", network, " connection from ", source.AddrString(), " to ", destination.AddrString())
		default:
			if network == N.NetworkICMP {
				w.logger.Warn(E.Cause(err, "link ", network, " connection from ", source.AddrString(), " to ", destination.AddrString()))
			}
		}
	}
	return routeDestination, err
}

func (w *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = w.Tag()
	metadata.InboundType = w.Type()
	metadata.Source = source
	for _, localPrefix := range w.localAddresses {
		if localPrefix.Contains(destination.Addr) {
			metadata.OriginDestination = destination
			if destination.Addr.Is4() {
				destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
			} else {
				destination.Addr = netip.IPv6Loopback()
			}
			break
		}
	}
	metadata.Destination = destination
	w.logger.InfoContext(ctx, "inbound connection from ", source)
	w.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	w.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (w *Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = w.Tag()
	metadata.InboundType = w.Type()
	metadata.Source = source
	metadata.Destination = destination
	for _, localPrefix := range w.localAddresses {
		if localPrefix.Contains(destination.Addr) {
			metadata.OriginDestination = destination
			if destination.Addr.Is4() {
				metadata.Destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
			} else {
				metadata.Destination.Addr = netip.IPv6Loopback()
			}
			conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), metadata.OriginDestination, metadata.Destination)
		}
	}
	w.logger.InfoContext(ctx, "inbound packet connection from ", source)
	w.logger.InfoContext(ctx, "inbound packet connection to ", destination)
	w.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (w *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		w.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if destination.IsFqdn() {
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, w.endpoint, network, destination, destinationAddresses)
	} else if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return w.endpoint.DialContext(ctx, network, destination)
}

func (w *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if destination.IsFqdn() {
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		packetConn, _, err := N.ListenSerial(ctx, w.endpoint, destination, destinationAddresses)
		if err != nil {
			return nil, err
		}
		return packetConn, err
	}
	return w.endpoint.ListenPacket(ctx, destination)
}

func (w *Endpoint) PreferredDomain(domain string) bool {
	return false
}

func (w *Endpoint) PreferredAddress(address netip.Addr) bool {
	return w.endpoint.Lookup(address) != nil
}

func (w *Endpoint) NewDirectRouteConnection(metadata adapter.InboundContext, routeContext tun.DirectRouteContext, timeout time.Duration) (tun.DirectRouteDestination, error) {
	return w.endpoint.NewDirectRouteConnection(metadata, routeContext, timeout)
}

func (w *Endpoint) DisplayType() string {
	str := C.ProxyDisplayName(w.Type())
	if !w.IsReady() {
		str += " ⚠️ Connecting..."
	}
	return str
}
