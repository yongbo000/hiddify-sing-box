package transport

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
)

// redirectDialer sends every dial to a fixed local address, so the transports
// can be exercised without booting a full sing-box instance (no detour
// registry, no service context).
type redirectDialer struct {
	destination M.Socksaddr
}

func (d *redirectDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, d.destination.String())
}

func (d *redirectDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	var listener net.ListenConfig
	return listener.ListenPacket(ctx, "udp", "")
}

var _ N.Dialer = (*redirectDialer)(nil)

// silentTCPServer accepts TCP connections and never answers, reproducing a
// peer that completes the handshake and then stalls (captive portal, dead
// resolver, blackholed route).
func silentTCPServer(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		var held []net.Conn
		defer func() {
			for _, conn := range held {
				conn.Close()
			}
		}()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			held = append(held, conn)
		}
	}()
	return listener
}

func testSocksaddr(t *testing.T, addr string) M.Socksaddr {
	t.Helper()
	serverAddr := M.ParseSocksaddr(addr)
	if !serverAddr.IsValid() {
		t.Fatalf("invalid server address %q", addr)
	}
	return serverAddr
}

// TestTCPTransportExchangeHonoursContextDeadline is the regression test for the
// 5 minute cacheLock deadlock: a silent upstream must not hold the exchange
// beyond the caller's context deadline.
func TestTCPTransportExchangeHonoursContextDeadline(t *testing.T) {
	listener := silentTCPServer(t)
	serverAddr := testSocksaddr(t, listener.Addr().String())

	transport := &TCPTransport{
		TransportAdapter: dns.NewTransportAdapter(C.DNSTypeTCP, "deadline-test", nil),
		dialer:           &redirectDialer{destination: serverAddr},
		serverAddr:       serverAddr,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	message := new(mDNS.Msg)
	message.SetQuestion("example.com.", mDNS.TypeA)

	start := time.Now()
	_, err := transport.Exchange(ctx, message)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected a timeout error from a silent DNS server")
	}
	if elapsed > time.Second {
		t.Fatalf("Exchange blocked for %v, expected to return within 1s", elapsed)
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("expected a timeout error, got %v", err)
	}
}

// TestUDPTransportExchangeTCPHonoursContextDeadline covers the TCP fallback
// path taken for truncated UDP responses.
func TestUDPTransportExchangeTCPHonoursContextDeadline(t *testing.T) {
	listener := silentTCPServer(t)
	serverAddr := testSocksaddr(t, listener.Addr().String())
	udpTransport := NewUDPRaw(
		logger.NOP(),
		dns.NewTransportAdapter(C.DNSTypeUDP, "deadline-test-udp", nil),
		&redirectDialer{destination: serverAddr},
		serverAddr,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	message := new(mDNS.Msg)
	message.SetQuestion("example.com.", mDNS.TypeA)

	start := time.Now()
	_, err := udpTransport.exchangeTCP(ctx, message)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected a timeout error from a silent DNS server")
	}
	if elapsed > time.Second {
		t.Fatalf("exchangeTCP blocked for %v, expected to return within 1s", elapsed)
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("expected a timeout error, got %v", err)
	}
}

// deadlineRecorder is a net.Conn stub that records SetDeadline calls.
type deadlineRecorder struct {
	net.Conn
	deadline time.Time
	calls    int
}

func (c *deadlineRecorder) SetDeadline(deadline time.Time) error {
	c.deadline = deadline
	c.calls++
	return nil
}

// TestSetExchangeDeadlinePrefersContextDeadline verifies the caller's context
// deadline wins over the global fallback.
func TestSetExchangeDeadlinePrefersContextDeadline(t *testing.T) {
	recorder := &deadlineRecorder{}
	ctxDeadline := time.Now().Add(300 * time.Millisecond)
	ctx, cancel := context.WithDeadline(context.Background(), ctxDeadline)
	defer cancel()

	setExchangeDeadline(ctx, recorder)

	if recorder.calls != 1 {
		t.Fatalf("expected exactly 1 SetDeadline call, got %d", recorder.calls)
	}
	if !recorder.deadline.Equal(ctxDeadline) {
		t.Fatalf("expected deadline %v, got %v", ctxDeadline, recorder.deadline)
	}
}

// TestSetExchangeDeadlineFallsBackToDefault covers the no-deadline branch: the
// connection must still be bounded by C.DNSTimeout instead of blocking forever.
func TestSetExchangeDeadlineFallsBackToDefault(t *testing.T) {
	recorder := &deadlineRecorder{}
	setExchangeDeadline(context.Background(), recorder)

	if recorder.calls != 1 {
		t.Fatalf("expected exactly 1 SetDeadline call, got %d", recorder.calls)
	}
	remaining := time.Until(recorder.deadline)
	if remaining <= 0 || remaining > C.DNSTimeout+time.Second {
		t.Fatalf("unexpected deadline %v (remaining %v)", recorder.deadline, remaining)
	}
}
