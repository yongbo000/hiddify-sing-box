package monitoring

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	logbox "github.com/sagernet/sing-box/log"
	singlogger "github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

func TestParseCloudflareTrace(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		wantIP      string
		wantCountry string
		wantErr     bool
	}{
		{
			name:        "valid IPv4 with country",
			body:        "fl=abc\nh=1.1.1.1\nip=203.0.113.7\nts=1700000000.0\nloc=NL\n",
			wantIP:      "203.0.113.7",
			wantCountry: "NL",
		},
		{
			name:        "valid IPv6 with country",
			body:        "ip=2001:db8::1\nloc=US\n",
			wantIP:      "2001:db8::1",
			wantCountry: "US",
		},
		{
			name:        "CRLF line endings",
			body:        "ip=198.51.100.9\r\nloc=de\r\n",
			wantIP:      "198.51.100.9",
			wantCountry: "DE",
		},
		{
			name:   "loc XX is ignored",
			body:   "ip=198.51.100.10\nloc=XX\n",
			wantIP: "198.51.100.10",
		},
		{
			name:   "loc T1 is ignored",
			body:   "ip=198.51.100.11\nloc=T1\n",
			wantIP: "198.51.100.11",
		},
		{
			name:    "invalid ip is rejected",
			body:    "ip=not-an-ip\nloc=US\n",
			wantErr: true,
		},
		{
			name:    "HTML error page is rejected",
			body:    "<html><body>captive portal</body></html>",
			wantErr: true,
		},
		{
			name:    "missing ip is rejected",
			body:    "loc=US\n",
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			info, err := parseCloudflareTrace([]byte(test.body))
			if test.wantErr {
				if err == nil {
					t.Fatalf("parseCloudflareTrace() error = nil, want error (got %+v)", info)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseCloudflareTrace() error = %v", err)
			}
			if info.IP != test.wantIP {
				t.Fatalf("IP = %q, want %q", info.IP, test.wantIP)
			}
			if info.CountryCode != test.wantCountry {
				t.Fatalf("CountryCode = %q, want %q", info.CountryCode, test.wantCountry)
			}
		})
	}
}

func TestParsePlainTextIP(t *testing.T) {
	for _, test := range []struct {
		name    string
		body    string
		wantIP  string
		wantErr bool
	}{
		{name: "valid IPv4", body: "203.0.113.7", wantIP: "203.0.113.7"},
		{name: "valid IPv6 with newline", body: "2001:db8::42\n", wantIP: "2001:db8::42"},
		{name: "invalid HTML", body: "<html>blocked</html>", wantErr: true},
		{name: "empty", body: "   \n", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			info, err := parsePlainTextIP([]byte(test.body))
			if test.wantErr {
				if err == nil {
					t.Fatalf("parsePlainTextIP() error = nil, want error (got %+v)", info)
				}
				return
			}
			if err != nil {
				t.Fatalf("parsePlainTextIP() error = %v", err)
			}
			if info.IP != test.wantIP {
				t.Fatalf("IP = %q, want %q", info.IP, test.wantIP)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Fetching
// ---------------------------------------------------------------------------

// fixedDialer always dials addr, ignoring the requested destination. It stands
// in for an outbound detour that tunnels to a local httptest server.
type fixedDialer struct {
	addr string
}

func (d *fixedDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "tcp", d.addr)
}

func (d *fixedDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("fixedDialer: listen packet not implemented")
}

func tlsConfigForServer(server *httptest.Server) *tls.Config {
	if transport, ok := server.Client().Transport.(*http.Transport); ok && transport.TLSClientConfig != nil {
		return transport.TLSClientConfig
	}
	return &tls.Config{}
}

// ipLookupTestServer serves one rotating path per provider on a single TLS
// listener, so a single trust configuration exercises provider failover.
type ipLookupTestServer struct {
	*httptest.Server
	mu     sync.Mutex
	paths  []string
	bodies []string
	codes  []int
	hits   []int
}

func newIPLookupTestServer(t *testing.T, paths []string, bodies []string, codes []int) *ipLookupTestServer {
	t.Helper()
	server := &ipLookupTestServer{paths: paths, bodies: bodies, codes: codes, hits: make([]int, len(paths))}
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		server.mu.Lock()
		index := -1
		for i, path := range server.paths {
			if path == request.URL.Path {
				index = i
				break
			}
		}
		if index >= 0 {
			server.hits[index]++
		}
		server.mu.Unlock()
		if index < 0 {
			http.NotFound(writer, request)
			return
		}
		writer.WriteHeader(server.codes[index])
		_, _ = writer.Write([]byte(server.bodies[index]))
	})
	server.Server = httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	return server
}

func (s *ipLookupTestServer) provider(t *testing.T, path string, parse func([]byte) (*adapter.IpInfo, error)) ipLookupProvider {
	t.Helper()
	return ipLookupProvider{url: s.URL + path, parse: parse}
}

func TestFetchIPInfoFallback(t *testing.T) {
	server := newIPLookupTestServer(t,
		[]string{"/error", "/garbage", "/trace", "/plain"},
		[]string{"<html>error</html>", "<html>captive portal</html>", "ip=203.0.113.77\nloc=NL\n", "198.51.100.42\n"},
		[]int{http.StatusInternalServerError, http.StatusOK, http.StatusOK, http.StatusOK},
	)
	detour := &fixedDialer{addr: server.Listener.Addr().String()}
	tlsCfg := tlsConfigForServer(server.Server)

	// #1 returns 500, #2 is valid: the fallback must win with #2's data.
	ipInfo, err := fetchIPInfo(context.Background(), detour, []ipLookupProvider{
		server.provider(t, "/error", parseCloudflareTrace),
		server.provider(t, "/trace", parseCloudflareTrace),
	}, tlsCfg)
	if err != nil {
		t.Fatalf("fetchIPInfo() error = %v", err)
	}
	if ipInfo.IP != "203.0.113.77" || ipInfo.CountryCode != "NL" {
		t.Fatalf("fetchIPInfo() = %+v, want 203.0.113.77/NL", ipInfo)
	}

	// #1 returns 500, #2 returns HTML garbage, #3 is a plain-text provider.
	ipInfo, err = fetchIPInfo(context.Background(), detour, []ipLookupProvider{
		server.provider(t, "/error", parseCloudflareTrace),
		server.provider(t, "/garbage", parseCloudflareTrace),
		server.provider(t, "/plain", parsePlainTextIP),
	}, tlsCfg)
	if err != nil {
		t.Fatalf("fetchIPInfo() plain fallback error = %v", err)
	}
	if ipInfo.IP != "198.51.100.42" {
		t.Fatalf("plain fallback IP = %q, want 198.51.100.42", ipInfo.IP)
	}

	// All providers fail -> error.
	if _, err = fetchIPInfo(context.Background(), detour, []ipLookupProvider{
		server.provider(t, "/error", parseCloudflareTrace),
		server.provider(t, "/garbage", parseCloudflareTrace),
	}, tlsCfg); err == nil {
		t.Fatal("fetchIPInfo() error = nil, want failure when every provider fails")
	}

	// nil detour is rejected outright.
	if _, err = fetchIPInfo(context.Background(), nil, defaultIPProviders, nil); err == nil {
		t.Fatal("fetchIPInfo(nil detour) error = nil, want error")
	}
}

func TestFetchIPInfoContextCancelled(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		select {
		case <-release:
		case <-request.Context().Done():
		}
	}))
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := fetchIPInfo(ctx, &fixedDialer{addr: slow.Listener.Addr().String()}, []ipLookupProvider{
		{url: slow.URL, parse: parsePlainTextIP},
	}, tlsConfigForServer(slow))
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("fetchIPInfo() error = nil, want context cancellation error")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("fetchIPInfo() took %v, want prompt abort on context cancellation", elapsed)
	}
}

// ---------------------------------------------------------------------------
// tester() integration
// ---------------------------------------------------------------------------

// ipTestOutbound is an outbound that succeeds a URL test against a local HTTP
// server and can optionally expose the split-tunnel WireGuard hooks.
type ipTestOutbound struct {
	tag      string
	typeName string
	dialAddr string
	localIP  string
	skip     bool
}

func (o *ipTestOutbound) Type() string           { return o.typeName }
func (o *ipTestOutbound) Tag() string            { return o.tag }
func (o *ipTestOutbound) Network() []string      { return []string{N.NetworkTCP} }
func (o *ipTestOutbound) Dependencies() []string { return nil }
func (o *ipTestOutbound) DisplayType() string    { return "Test" }
func (o *ipTestOutbound) IsReady() bool          { return true }

func (o *ipTestOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "tcp", o.dialAddr)
}

func (o *ipTestOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("ipTestOutbound: listen packet not implemented")
}

func (o *ipTestOutbound) SkipURLTest() bool { return o.skip }
func (o *ipTestOutbound) LocalIP() string   { return o.localIP }

// newIPTesterMonitoring builds a monitoring instance wired to a local HTTP 204
// server so urltest.URLTest succeeds instantly.
func newIPTesterMonitoring(t *testing.T) (*OutboundMonitoring, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithCancel(context.Background())
	m := &OutboundMonitoring{
		ctx:            ctx,
		cancel:         cancel,
		logger:         logbox.ContextLogger(singlogger.NOP()),
		outbounds:      make(map[string]*outboundState),
		groups:         make(map[string]*groupState),
		history:        urltest.NewHistoryStorage(),
		urls:           []string{server.URL},
		urlTestTimeout: defaultURLTestTimeout,
		mainInterval:   defaultInterval,
		priorityQueue:  make(chan *testTask, 16),
		normalQueue:    make(chan *testTask, 16),
	}
	// Prevent InterfaceUpdated from kicking off a background probe cycle while
	// assertions inspect the state.
	m.cycleRunning.Store(true)
	t.Cleanup(cancel)
	return m, server
}

func addIPTestOutbound(m *OutboundMonitoring, out *ipTestOutbound) {
	m.outbounds[out.tag] = &outboundState{
		outbound:  out,
		groupTags: []string{},
		invalid:   true,
	}
	if m.groups[""] == nil {
		m.groups[""] = &groupState{tag: "", outbounds: map[string]struct{}{}}
	}
	m.groups[""].outbounds[out.tag] = struct{}{}
}

func TestTesterPopulatesAndCachesIPInfo(t *testing.T) {
	m, server := newIPTesterMonitoring(t)
	addIPTestOutbound(m, &ipTestOutbound{tag: "proxy", typeName: "vless", dialAddr: server.Listener.Addr().String()})

	var lookupCalls atomic.Int32
	m.ipLookupFn = func(ctx context.Context, detour N.Dialer) (*adapter.IpInfo, error) {
		lookupCalls.Add(1)
		return &adapter.IpInfo{IP: "203.0.113.5", CountryCode: "NL"}, nil
	}

	// First live test: lookup runs and the IP is stored in the history.
	history, err := m.tester(context.Background(), "proxy")
	if err != nil {
		t.Fatalf("tester() error = %v", err)
	}
	if history.Delay >= TimeoutDelay {
		t.Fatalf("tester() delay = %d, want a healthy non-timeout delay", history.Delay)
	}
	if history.IpInfo == nil || history.IpInfo.IP != "203.0.113.5" {
		t.Fatalf("tester() IpInfo = %+v, want 203.0.113.5", history.IpInfo)
	}
	m.applyResult(testOutcome{outboundTag: "proxy", history: history})
	if lookupCalls.Load() != 1 {
		t.Fatalf("ipLookupFn calls = %d, want 1", lookupCalls.Load())
	}

	state := m.outbounds["proxy"]
	state.mu.Lock()
	storedInfo := state.history.IpInfo
	updatedAt := state.ipUpdatedAt
	state.mu.Unlock()
	if storedInfo == nil || storedInfo.IP != "203.0.113.5" {
		t.Fatalf("stored IpInfo = %+v, want 203.0.113.5", storedInfo)
	}
	if updatedAt.IsZero() {
		t.Fatal("ipUpdatedAt is zero after a successful lookup")
	}

	// Second test within the refresh interval must not re-run the lookup.
	history, err = m.tester(context.Background(), "proxy")
	if err != nil {
		t.Fatalf("second tester() error = %v", err)
	}
	m.applyResult(testOutcome{outboundTag: "proxy", history: history})
	if lookupCalls.Load() != 1 {
		t.Fatalf("ipLookupFn calls = %d after cached probe, want 1", lookupCalls.Load())
	}
	state.mu.Lock()
	storedInfo = state.history.IpInfo
	state.mu.Unlock()
	if storedInfo == nil || storedInfo.IP != "203.0.113.5" {
		t.Fatalf("cached IpInfo = %+v, want preserved 203.0.113.5", storedInfo)
	}

	// InterfaceUpdated clears ipUpdatedAt but keeps the displayed IP.
	m.InterfaceUpdated()
	state.mu.Lock()
	storedInfo = state.history.IpInfo
	updatedAt = state.ipUpdatedAt
	state.mu.Unlock()
	if storedInfo == nil || storedInfo.IP != "203.0.113.5" {
		t.Fatalf("InterfaceUpdated cleared the displayed IP: %+v", storedInfo)
	}
	if !updatedAt.IsZero() {
		t.Fatalf("ipUpdatedAt = %v after InterfaceUpdated, want zero", updatedAt)
	}

	// Next test refreshes the IP.
	m.ipLookupFn = func(ctx context.Context, detour N.Dialer) (*adapter.IpInfo, error) {
		lookupCalls.Add(1)
		return &adapter.IpInfo{IP: "198.51.100.9", CountryCode: "DE"}, nil
	}
	history, err = m.tester(context.Background(), "proxy")
	if err != nil {
		t.Fatalf("refresh tester() error = %v", err)
	}
	m.applyResult(testOutcome{outboundTag: "proxy", history: history})
	if lookupCalls.Load() != 2 {
		t.Fatalf("ipLookupFn calls = %d after network switch, want 2", lookupCalls.Load())
	}
	state.mu.Lock()
	storedInfo = state.history.IpInfo
	state.mu.Unlock()
	if storedInfo == nil || storedInfo.IP != "198.51.100.9" {
		t.Fatalf("refreshed IpInfo = %+v, want 198.51.100.9", storedInfo)
	}
}

func TestTesterIPLookupFailureKeepsHealthyDelay(t *testing.T) {
	m, server := newIPTesterMonitoring(t)
	addIPTestOutbound(m, &ipTestOutbound{tag: "proxy", typeName: "vless", dialAddr: server.Listener.Addr().String()})

	var lookupCalls atomic.Int32
	m.ipLookupFn = func(ctx context.Context, detour N.Dialer) (*adapter.IpInfo, error) {
		lookupCalls.Add(1)
		return nil, errors.New("lookup unreachable")
	}

	history, err := m.tester(context.Background(), "proxy")
	if err != nil {
		t.Fatalf("tester() error = %v, want nil even when IP lookup fails", err)
	}
	if lookupCalls.Load() != 1 {
		t.Fatalf("ipLookupFn calls = %d, want 1", lookupCalls.Load())
	}
	if history.Delay >= TimeoutDelay {
		t.Fatalf("tester() delay = %d, want a healthy non-timeout delay", history.Delay)
	}
	if history.IpInfo != nil {
		t.Fatalf("tester() IpInfo = %+v, want nil after lookup failure", history.IpInfo)
	}

	m.applyResult(testOutcome{outboundTag: "proxy", history: history})
	state := m.outbounds["proxy"]
	state.mu.Lock()
	delay, invalid := state.history.Delay, state.invalid
	state.mu.Unlock()
	if delay == TimeoutDelay || invalid {
		t.Fatalf("applyResult() stored delay=%d invalid=%v, want healthy and valid", delay, invalid)
	}
}

func TestTesterSkipURLTestUsesLocalIP(t *testing.T) {
	m, _ := newIPTesterMonitoring(t)
	addIPTestOutbound(m, &ipTestOutbound{
		tag:      "wg-split",
		typeName: "wireguard",
		localIP:  "10.0.0.2",
		skip:     true,
	})

	var lookupCalls atomic.Int32
	m.ipLookupFn = func(ctx context.Context, detour N.Dialer) (*adapter.IpInfo, error) {
		lookupCalls.Add(1)
		return &adapter.IpInfo{IP: "203.0.113.9"}, nil
	}

	history, err := m.tester(context.Background(), "wg-split")
	if err != nil {
		t.Fatalf("tester() error = %v", err)
	}
	if history.Delay != 1 {
		t.Fatalf("tester() delay = %d, want 1 for SkipURLTest outbound", history.Delay)
	}
	if history.IpInfo == nil || history.IpInfo.IP != "10.0.0.2" {
		t.Fatalf("tester() IpInfo = %+v, want local IP 10.0.0.2", history.IpInfo)
	}
	if lookupCalls.Load() != 0 {
		t.Fatalf("ipLookupFn calls = %d, want 0 for SkipURLTest outbound", lookupCalls.Load())
	}
}

func TestTesterSplitTunnelURLProbesRealServiceAndKeepsLocalIP(t *testing.T) {
	m, _ := newIPTesterMonitoring(t)

	var splitHits atomic.Int32
	splitServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		splitHits.Add(1)
		time.Sleep(5 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer splitServer.Close()

	m.splitTunnelURL = splitServer.URL
	addIPTestOutbound(m, &ipTestOutbound{
		tag:      "wg-split",
		typeName: "wireguard",
		dialAddr: splitServer.Listener.Addr().String(),
		localIP:  "10.0.0.2",
		skip:     true,
	})

	var lookupCalls atomic.Int32
	m.ipLookupFn = func(ctx context.Context, detour N.Dialer) (*adapter.IpInfo, error) {
		lookupCalls.Add(1)
		return &adapter.IpInfo{IP: "203.0.113.9"}, nil
	}

	history, err := m.tester(context.Background(), "wg-split")
	if err != nil {
		t.Fatalf("tester() error = %v", err)
	}
	if splitHits.Load() == 0 {
		t.Fatal("expected split-tunnel server to be probed")
	}
	if history.Delay < 4 || history.Delay >= TimeoutDelay {
		t.Fatalf("tester() delay = %d, want real measured delay >= 4ms", history.Delay)
	}
	if history.TotalDelay < history.Delay {
		t.Fatalf("tester() totalDelay = %d < delay %d", history.TotalDelay, history.Delay)
	}
	if history.IpInfo == nil || history.IpInfo.IP != "10.0.0.2" {
		t.Fatalf("tester() IpInfo = %+v, want local IP 10.0.0.2", history.IpInfo)
	}
	if lookupCalls.Load() != 0 {
		t.Fatalf("ipLookupFn calls = %d, want 0 for split-tunnel WireGuard", lookupCalls.Load())
	}

	splitServer.Close()
	failed, err := m.tester(context.Background(), "wg-split")
	if err == nil || failed.Delay != TimeoutDelay {
		t.Fatalf("tester() after close = (delay=%d, err=%v), want TimeoutDelay and error", failed.Delay, err)
	}
}

func TestTesterSkipsIPLookupForHiddenAndInternalOutbounds(t *testing.T) {
	for _, test := range []struct {
		name     string
		tag      string
		typeName string
	}{
		{name: "hidden direct", tag: "direct §hide§", typeName: "direct"},
		{name: "direct", tag: "direct-out", typeName: "direct"},
		{name: "block", tag: "block-out", typeName: "block"},
		{name: "dns", tag: "dns-out", typeName: "dns"},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, server := newIPTesterMonitoring(t)
			addIPTestOutbound(m, &ipTestOutbound{tag: test.tag, typeName: test.typeName, dialAddr: server.Listener.Addr().String()})

			var lookupCalls atomic.Int32
			m.ipLookupFn = func(ctx context.Context, detour N.Dialer) (*adapter.IpInfo, error) {
				lookupCalls.Add(1)
				return &adapter.IpInfo{IP: "203.0.113.9"}, nil
			}

			history, err := m.tester(context.Background(), test.tag)
			if err != nil {
				t.Fatalf("tester() error = %v", err)
			}
			if history.Delay >= TimeoutDelay {
				t.Fatalf("tester() delay = %d, want a healthy non-timeout delay", history.Delay)
			}
			if history.IpInfo != nil {
				t.Fatalf("tester() IpInfo = %+v, want nil for internal outbound", history.IpInfo)
			}
			if lookupCalls.Load() != 0 {
				t.Fatalf("ipLookupFn calls = %d, want 0 for internal outbound", lookupCalls.Load())
			}
		})
	}
}
