package dns

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	mDNS "github.com/miekg/dns"
)

// fakeDNSTransport is a minimal adapter.DNSTransport driven by a handler, so a
// transport can model a hanging resolver or an immediate answer.
type fakeDNSTransport struct {
	tag       string
	handler   func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error)
	resetLock sync.Mutex
	resets    int
}

func (t *fakeDNSTransport) Start(stage adapter.StartStage) error { return nil }
func (t *fakeDNSTransport) Close() error                         { return nil }
func (t *fakeDNSTransport) Type() string                         { return "fake" }
func (t *fakeDNSTransport) Tag() string                          { return t.tag }
func (t *fakeDNSTransport) Dependencies() []string               { return nil }
func (t *fakeDNSTransport) Reset() {
	t.resetLock.Lock()
	defer t.resetLock.Unlock()
	t.resets++
}

func (t *fakeDNSTransport) ResetCount() int {
	t.resetLock.Lock()
	defer t.resetLock.Unlock()
	return t.resets
}

func (t *fakeDNSTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	return t.handler(ctx, message)
}

var _ adapter.DNSTransport = (*fakeDNSTransport)(nil)

// fakeDNSClient counts exchanges per transport tag and delegates to the
// transport, which is what the real client does once cache is bypassed.
type fakeDNSClient struct {
	accessLock sync.Mutex
	calls      map[string]int
	reject     map[string]error
}

func newFakeDNSClient() *fakeDNSClient {
	return &fakeDNSClient{
		calls:  make(map[string]int),
		reject: make(map[string]error),
	}
}

func (c *fakeDNSClient) Start() {}

func (c *fakeDNSClient) Exchange(ctx context.Context, transport adapter.DNSTransport, message *mDNS.Msg, options adapter.DNSQueryOptions, responseChecker func(responseAddrs []netip.Addr) bool) (*mDNS.Msg, error) {
	c.accessLock.Lock()
	tag := transport.Tag()
	c.calls[tag]++
	rejectErr := c.reject[tag]
	c.accessLock.Unlock()
	if rejectErr != nil {
		return nil, rejectErr
	}
	return transport.Exchange(ctx, message)
}

func (c *fakeDNSClient) Lookup(ctx context.Context, transport adapter.DNSTransport, domain string, options adapter.DNSQueryOptions, responseChecker func(responseAddrs []netip.Addr) bool) ([]netip.Addr, error) {
	c.accessLock.Lock()
	tag := transport.Tag()
	c.calls[tag]++
	rejectErr := c.reject[tag]
	c.accessLock.Unlock()
	if rejectErr != nil {
		return nil, rejectErr
	}
	msg := &mDNS.Msg{
		MsgHdr: mDNS.MsgHdr{Id: 1},
		Question: []mDNS.Question{{
			Name:  mDNS.Fqdn(domain),
			Qtype: mDNS.TypeA,
		}},
	}
	resp, err := transport.Exchange(ctx, msg)
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	for _, rr := range resp.Answer {
		if a, ok := rr.(*mDNS.A); ok {
			addrs = append(addrs, M.AddrFromIP(a.A))
		}
	}
	return addrs, nil
}

func (c *fakeDNSClient) ClearCache() {}

func (c *fakeDNSClient) CallCount(tag string) int {
	c.accessLock.Lock()
	defer c.accessLock.Unlock()
	return c.calls[tag]
}

var _ adapter.DNSClient = (*fakeDNSClient)(nil)

type fakeTransportManager struct {
	transports []adapter.DNSTransport
	defaultTag string
}

func (m *fakeTransportManager) Start(stage adapter.StartStage) error { return nil }
func (m *fakeTransportManager) Close() error                         { return nil }
func (m *fakeTransportManager) Transports() []adapter.DNSTransport   { return m.transports }
func (m *fakeTransportManager) Default() adapter.DNSTransport {
	for _, transport := range m.transports {
		if transport.Tag() == m.defaultTag {
			return transport
		}
	}
	return nil
}
func (m *fakeTransportManager) Transport(tag string) (adapter.DNSTransport, bool) {
	for _, transport := range m.transports {
		if transport.Tag() == tag {
			return transport, true
		}
	}
	return nil, false
}
func (m *fakeTransportManager) FakeIP() adapter.FakeIPTransport { return nil }
func (m *fakeTransportManager) Remove(tag string) error         { return nil }
func (m *fakeTransportManager) Create(ctx context.Context, logger log.ContextLogger, tag string, transportType string, options any) error {
	return nil
}

var _ adapter.DNSTransportManager = (*fakeTransportManager)(nil)

// fakeDNSRule always matches, and answers with a fixed DNS route action.
type fakeDNSRule struct {
	server         string
	bypassIfFailed bool
	addressLimit   bool
}

func (r *fakeDNSRule) Match(metadata *adapter.InboundContext) bool { return true }
func (r *fakeDNSRule) String() string                              { return "fake-rule" }
func (r *fakeDNSRule) Start() error                                { return nil }
func (r *fakeDNSRule) Close() error                                { return nil }
func (r *fakeDNSRule) Type() string                                { return "default" }
func (r *fakeDNSRule) Action() adapter.RuleAction {
	return &R.RuleActionDNSRoute{
		Server: r.server,
		RuleActionDNSRouteOptions: R.RuleActionDNSRouteOptions{
			BypassIfFailed: r.bypassIfFailed,
		},
	}
}
func (r *fakeDNSRule) WithAddressLimit() bool                                  { return r.addressLimit }
func (r *fakeDNSRule) MatchAddressLimit(metadata *adapter.InboundContext) bool { return true }
func (r *fakeDNSRule) BypassIfFailed() bool                                    { return r.bypassIfFailed }

var _ adapter.DNSRule = (*fakeDNSRule)(nil)

func newTestQuery() *mDNS.Msg {
	return &mDNS.Msg{
		MsgHdr: mDNS.MsgHdr{
			Id: 1,
		},
		Question: []mDNS.Question{{
			Name:  "example.com.",
			Qtype: mDNS.TypeA,
		}},
	}
}

func newAnswer(message *mDNS.Msg, address string) *mDNS.Msg {
	return &mDNS.Msg{
		MsgHdr: mDNS.MsgHdr{
			Id:       message.Id,
			Response: true,
			Rcode:    mDNS.RcodeSuccess,
		},
		Question: message.Question,
		Answer: []mDNS.RR{&mDNS.A{
			Hdr: mDNS.RR_Header{
				Name:   message.Question[0].Name,
				Rrtype: mDNS.TypeA,
				Class:  mDNS.ClassINET,
				Ttl:    60,
			},
			A: net.ParseIP(address).To4(),
		}},
	}
}

type failoverFixture struct {
	router    *Router
	client    *fakeDNSClient
	primary   *fakeDNSTransport
	secondary *fakeDNSTransport
}

// newFailoverFixture wires a primary transport that hangs until its context is
// done and a secondary transport that answers immediately.
func newFailoverFixture(t *testing.T) *failoverFixture {
	t.Helper()
	primary := &fakeDNSTransport{
		tag: "primary",
		handler: func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	secondary := &fakeDNSTransport{
		tag: "secondary",
		handler: func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
			return newAnswer(message, "8.8.8.8"), nil
		},
	}
	client := newFakeDNSClient()
	manager := &fakeTransportManager{
		transports: []adapter.DNSTransport{primary, secondary},
		defaultTag: "secondary",
	}
	router := &Router{
		ctx:                  context.Background(),
		logger:               logger.NOP(),
		client:               client,
		transport:            manager,
		rules:                []adapter.DNSRule{&fakeDNSRule{server: "primary", bypassIfFailed: true}, &fakeDNSRule{server: "secondary"}},
		failedUntil:          make(map[string]time.Time),
		bypassAttemptTimeout: 150 * time.Millisecond,
		bypassCooldown:       30 * time.Second,
	}
	return &failoverFixture{
		router:    router,
		client:    client,
		primary:   primary,
		secondary: secondary,
	}
}

func TestExchangeBypassIfFailedAttemptIsBounded(t *testing.T) {
	fixture := newFailoverFixture(t)

	startAt := time.Now()
	response, err := fixture.router.Exchange(context.Background(), newTestQuery(), adapter.DNSQueryOptions{})
	elapsed := time.Since(startAt)

	if err != nil {
		t.Fatalf("exchange failed: %v", err)
	}
	if response == nil || len(response.Answer) != 1 {
		t.Fatalf("expected the secondary answer, got %+v", response)
	}
	if elapsed < fixture.router.bypassAttemptTimeout {
		t.Fatalf("primary attempt returned in %v, expected at least %v", elapsed, fixture.router.bypassAttemptTimeout)
	}
	if elapsed > time.Second {
		t.Fatalf("primary attempt burned %v, expected the attempt timeout to bound it", elapsed)
	}
	if primaryCalls := fixture.client.CallCount("primary"); primaryCalls != 1 {
		t.Fatalf("expected 1 primary call, got %d", primaryCalls)
	}
	if secondaryCalls := fixture.client.CallCount("secondary"); secondaryCalls != 1 {
		t.Fatalf("expected 1 secondary call, got %d", secondaryCalls)
	}
	if !fixture.router.isTransportInCooldown("primary", time.Now()) {
		t.Fatal("expected the failed primary transport to be in cooldown")
	}
}

func TestExchangeSkipsTransportDuringCooldown(t *testing.T) {
	fixture := newFailoverFixture(t)

	if _, err := fixture.router.Exchange(context.Background(), newTestQuery(), adapter.DNSQueryOptions{}); err != nil {
		t.Fatalf("first exchange failed: %v", err)
	}

	startAt := time.Now()
	response, err := fixture.router.Exchange(context.Background(), newTestQuery(), adapter.DNSQueryOptions{})
	elapsed := time.Since(startAt)

	if err != nil {
		t.Fatalf("second exchange failed: %v", err)
	}
	if response == nil || len(response.Answer) != 1 {
		t.Fatalf("expected the secondary answer, got %+v", response)
	}
	if elapsed > 100*time.Millisecond {
		t.Fatalf("cooldown skip took %v, expected an immediate fallback", elapsed)
	}
	if primaryCalls := fixture.client.CallCount("primary"); primaryCalls != 1 {
		t.Fatalf("expected the dying primary to stay at 1 call, got %d", primaryCalls)
	}
	if secondaryCalls := fixture.client.CallCount("secondary"); secondaryCalls != 2 {
		t.Fatalf("expected 2 secondary calls, got %d", secondaryCalls)
	}
}

func TestResetNetworkClearsCooldown(t *testing.T) {
	fixture := newFailoverFixture(t)

	if _, err := fixture.router.Exchange(context.Background(), newTestQuery(), adapter.DNSQueryOptions{}); err != nil {
		t.Fatalf("first exchange failed: %v", err)
	}
	if !fixture.router.isTransportInCooldown("primary", time.Now()) {
		t.Fatal("expected the failed primary transport to be in cooldown")
	}

	fixture.router.ResetNetwork()

	if fixture.router.isTransportInCooldown("primary", time.Now()) {
		t.Fatal("expected ResetNetwork to clear every cooldown")
	}
	if fixture.primary.ResetCount() != 1 {
		t.Fatalf("expected the primary transport to be reset once, got %d", fixture.primary.ResetCount())
	}

	if _, err := fixture.router.Exchange(context.Background(), newTestQuery(), adapter.DNSQueryOptions{}); err != nil {
		t.Fatalf("third exchange failed: %v", err)
	}
	if primaryCalls := fixture.client.CallCount("primary"); primaryCalls != 2 {
		t.Fatalf("expected the primary to be retried after ResetNetwork, got %d calls", primaryCalls)
	}
}

// TestExchangeFinalRuleIgnoresBypassAttemptTimeout makes sure the attempt cap
// only applies to `bypass_if_failed` rules: a Final transport may legitimately
// take longer than bypassAttemptTimeout.
func TestExchangeFinalRuleIgnoresBypassAttemptTimeout(t *testing.T) {
	secondary := &fakeDNSTransport{
		tag: "final",
		handler: func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(250 * time.Millisecond):
				return newAnswer(message, "1.1.1.1"), nil
			}
		},
	}
	client := newFakeDNSClient()
	manager := &fakeTransportManager{
		transports: []adapter.DNSTransport{secondary},
		defaultTag: "final",
	}
	router := &Router{
		ctx:                  context.Background(),
		logger:               logger.NOP(),
		client:               client,
		transport:            manager,
		failedUntil:          make(map[string]time.Time),
		bypassAttemptTimeout: 50 * time.Millisecond,
		bypassCooldown:       30 * time.Second,
	}

	parentCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	startAt := time.Now()
	response, err := router.Exchange(parentCtx, newTestQuery(), adapter.DNSQueryOptions{})
	elapsed := time.Since(startAt)

	if err != nil {
		t.Fatalf("final rule exchange failed: %v", err)
	}
	if response == nil || len(response.Answer) != 1 {
		t.Fatalf("expected the final answer, got %+v", response)
	}
	if elapsed < 250*time.Millisecond {
		t.Fatalf("final exchange returned in %v, expected the 250ms handler to complete", elapsed)
	}
	if router.isTransportInCooldown("final", time.Now()) {
		t.Fatal("final rule must never be put in cooldown")
	}
}

// TestExchangeRejectedResponseDoesNotMarkFailure covers the address-limit
// rejection path: the transport answered, so it must not be cooled down.
func TestExchangeRejectedResponseDoesNotMarkFailure(t *testing.T) {
	primary := &fakeDNSTransport{
		tag: "primary",
		handler: func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
			return newAnswer(message, "10.0.0.1"), nil
		},
	}
	secondary := &fakeDNSTransport{
		tag: "secondary",
		handler: func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
			return newAnswer(message, "8.8.8.8"), nil
		},
	}
	client := newFakeDNSClient()
	client.reject["primary"] = ErrResponseRejected
	manager := &fakeTransportManager{
		transports: []adapter.DNSTransport{primary, secondary},
		defaultTag: "secondary",
	}
	router := &Router{
		ctx:                  context.Background(),
		logger:               logger.NOP(),
		client:               client,
		transport:            manager,
		rules:                []adapter.DNSRule{&fakeDNSRule{server: "primary", bypassIfFailed: true, addressLimit: true}, &fakeDNSRule{server: "secondary"}},
		failedUntil:          make(map[string]time.Time),
		bypassAttemptTimeout: 150 * time.Millisecond,
		bypassCooldown:       30 * time.Second,
	}

	response, err := router.Exchange(context.Background(), newTestQuery(), adapter.DNSQueryOptions{})
	if err != nil {
		t.Fatalf("exchange failed: %v", err)
	}
	if response == nil || len(response.Answer) != 1 {
		t.Fatalf("expected the secondary answer, got %+v", response)
	}
	if router.isTransportInCooldown("primary", time.Now()) {
		t.Fatal("a rejected response must not put the transport in cooldown")
	}
}

func TestTransportCooldownExpires(t *testing.T) {
	router := &Router{
		failedUntil:    make(map[string]time.Time),
		bypassCooldown: 30 * time.Second,
	}
	now := time.Now()
	router.markTransportFailed("primary", now)
	if !router.isTransportInCooldown("primary", now) {
		t.Fatal("expected the transport to be in cooldown")
	}
	if router.isTransportInCooldown("primary", now.Add(31*time.Second)) {
		t.Fatal("expected the expired cooldown to be ignored")
	}
	router.failedMu.Lock()
	_, stillPresent := router.failedUntil["primary"]
	router.failedMu.Unlock()
	if stillPresent {
		t.Fatal("expected the expired cooldown entry to be removed")
	}
}

func TestLookupPinnedTransportFallsOverViaBypassRuleAndCooldown(t *testing.T) {
	fixture := newFailoverFixture(t)

	// Pinned primary transport (as used by DefaultDomainResolver) must bound
	// the primary attempt and fail over to secondary via matching BypassIfFailed rule.
	startAt := time.Now()
	addrs, err := fixture.router.Lookup(context.Background(), "proxy.example.com", adapter.DNSQueryOptions{
		Transport: fixture.primary,
		Strategy:  C.DomainStrategyIPv4Only,
	})
	elapsed := time.Since(startAt)
	if err != nil {
		t.Fatalf("pinned Lookup failover failed: %v", err)
	}
	if len(addrs) != 1 || addrs[0].String() != "8.8.8.8" {
		t.Fatalf("expected failover answer [8.8.8.8], got %v", addrs)
	}
	if elapsed < fixture.router.bypassAttemptTimeout || elapsed > time.Second {
		t.Fatalf("unexpected failover duration %v", elapsed)
	}
	if !fixture.router.isTransportInCooldown("primary", time.Now()) {
		t.Fatal("expected failed pinned primary to enter cooldown")
	}

	// Second pinned Lookup during cooldown must skip primary immediately.
	startAt = time.Now()
	addrs, err = fixture.router.Lookup(context.Background(), "proxy.example.com", adapter.DNSQueryOptions{
		Transport: fixture.primary,
		Strategy:  C.DomainStrategyIPv4Only,
	})
	elapsed = time.Since(startAt)
	if err != nil || len(addrs) != 1 || addrs[0].String() != "8.8.8.8" {
		t.Fatalf("second pinned Lookup failed: addrs=%v err=%v", addrs, err)
	}
	if elapsed > 100*time.Millisecond {
		t.Fatalf("cooldown skip took %v, expected immediate fallback", elapsed)
	}
	if primaryCalls := fixture.client.CallCount("primary"); primaryCalls != 1 {
		t.Fatalf("expected primary to stay at 1 call during cooldown, got %d", primaryCalls)
	}
}

func TestClientCachesEDNS0PaddingTypeHTTPSAndIsolatesIndependentLocks(t *testing.T) {
	var hitsMu sync.Mutex
	hits := make(map[string]int)

	makeTransport := func(tag string, ip string, delay time.Duration) *fakeDNSTransport {
		return &fakeDNSTransport{
			tag: tag,
			handler: func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
				if delay > 0 {
					time.Sleep(delay)
				}
				hitsMu.Lock()
				hits[tag]++
				hitsMu.Unlock()
				if message.Question[0].Qtype == mDNS.TypeHTTPS {
					return FixedResponseStatus(message, mDNS.RcodeSuccess), nil
				}
				return newAnswer(message, ip), nil
			},
		}
	}

	t1 := makeTransport("direct", "1.1.1.1", 0)
	t2 := makeTransport("remote", "8.8.8.8", 0)
	client := NewClient(ClientOptions{
		IndependentCache: true,
		CacheCapacity:    1024,
		Logger:           logger.NOP(),
	})

	// 1. EDNS0 PADDING/COOKIE must NOT disable caching.
	qPad := newTestQuery()
	opt := &mDNS.OPT{
		Hdr: mDNS.RR_Header{Name: ".", Rrtype: mDNS.TypeOPT, Class: 1232},
		Option: []mDNS.EDNS0{
			&mDNS.EDNS0_PADDING{Padding: make([]byte, 16)},
			&mDNS.EDNS0_COOKIE{Code: mDNS.EDNS0COOKIE, Cookie: "0102030405060708"},
		},
	}
	qPad.Extra = []mDNS.RR{opt}
	if _, err := client.Exchange(context.Background(), t1, qPad, adapter.DNSQueryOptions{}, nil); err != nil {
		t.Fatalf("first EDNS0 exchange failed: %v", err)
	}
	if _, err := client.Exchange(context.Background(), t1, qPad, adapter.DNSQueryOptions{}, nil); err != nil {
		t.Fatalf("second EDNS0 exchange failed: %v", err)
	}
	hitsMu.Lock()
	directHits := hits["direct"]
	hitsMu.Unlock()
	if directHits != 1 {
		t.Fatalf("expected EDNS0-padded query to hit cache (1 transport call), got %d", directHits)
	}

	// 2. TypeHTTPS empty NODATA must be cached for 60s instead of hitting upstream every time.
	qHTTPS := &mDNS.Msg{
		MsgHdr:   mDNS.MsgHdr{Id: 2},
		Question: []mDNS.Question{{Name: "apple.com.", Qtype: mDNS.TypeHTTPS, Qclass: mDNS.ClassINET}},
	}
	if _, err := client.Exchange(context.Background(), t1, qHTTPS, adapter.DNSQueryOptions{}, nil); err != nil {
		t.Fatalf("first TypeHTTPS exchange failed: %v", err)
	}
	if _, err := client.Exchange(context.Background(), t1, qHTTPS, adapter.DNSQueryOptions{}, nil); err != nil {
		t.Fatalf("second TypeHTTPS exchange failed: %v", err)
	}
	hitsMu.Lock()
	directHits = hits["direct"]
	hitsMu.Unlock()
	if directHits != 2 {
		t.Fatalf("expected TypeHTTPS NODATA to be cached (total 2 calls on direct), got %d", directHits)
	}

	// 3. Strategy-rejected AAAA returns a synthetic 60s negative SOA without hitting upstream.
	qAAAA := &mDNS.Msg{
		MsgHdr:   mDNS.MsgHdr{Id: 3},
		Question: []mDNS.Question{{Name: "example.com.", Qtype: mDNS.TypeAAAA, Qclass: mDNS.ClassINET}},
	}
	respAAAA, err := client.Exchange(context.Background(), t1, qAAAA, adapter.DNSQueryOptions{
		Strategy: C.DomainStrategyIPv4Only,
	}, nil)
	if err != nil {
		t.Fatalf("strategy-rejected AAAA failed: %v", err)
	}
	if len(respAAAA.Ns) == 0 {
		t.Fatal("expected negative SOA authority record for strategy-rejected AAAA")
	}

	// 4. IndependentCache inflight locks must be isolated by transportTag (concurrent
	// queries for the same domain on different transports must not block each other).
	slowDirect := makeTransport("slow-direct", "1.1.1.1", 120*time.Millisecond)
	fastRemote := makeTransport("fast-remote", "8.8.8.8", 0)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = client.Exchange(context.Background(), slowDirect, newTestQuery(), adapter.DNSQueryOptions{}, nil)
	}()
	time.Sleep(15 * time.Millisecond)
	start := time.Now()
	resp, err := client.Exchange(context.Background(), fastRemote, newTestQuery(), adapter.DNSQueryOptions{}, nil)
	elapsed := time.Since(start)
	wg.Wait()
	if err != nil || len(resp.Answer) != 1 {
		t.Fatalf("fastRemote exchange failed: resp=%v err=%v", resp, err)
	}
	if elapsed > 60*time.Millisecond {
		t.Fatalf("fastRemote waited %v behind slowDirect; transportCacheLock collided across transports", elapsed)
	}
	if _, err := client.Exchange(context.Background(), t2, newTestQuery(), adapter.DNSQueryOptions{}, nil); err != nil {
		t.Fatalf("t2 exchange failed: %v", err)
	}
}
