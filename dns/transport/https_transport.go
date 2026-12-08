package transport

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"

	"golang.org/x/net/http2"
)

var errFallback = E.New("fallback to HTTP/1.1")

type trackedConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(c.onClose)
	return c.Conn.Close()
}

type HTTPSTransportWrapper struct {
	dialer         tls.Dialer
	serverAddr     M.Socksaddr
	http2Transport *http2.Transport
	httpTransport  *http.Transport
	fallback       *atomic.Bool
	connMu         sync.Mutex
	activeConns    map[net.Conn]struct{}
}

func NewHTTPSTransportWrapper(dialer tls.Dialer, serverAddr M.Socksaddr) *HTTPSTransportWrapper {
	w := &HTTPSTransportWrapper{
		dialer:      dialer,
		serverAddr:  serverAddr,
		fallback:    new(atomic.Bool),
		activeConns: make(map[net.Conn]struct{}),
	}
	track := func(conn net.Conn) net.Conn {
		tc := &trackedConn{Conn: conn}
		tc.onClose = func() {
			w.connMu.Lock()
			delete(w.activeConns, tc)
			w.connMu.Unlock()
		}
		w.connMu.Lock()
		w.activeConns[tc] = struct{}{}
		w.connMu.Unlock()
		return tc
	}
	w.http2Transport = &http2.Transport{
		ReadIdleTimeout: 30 * time.Second,
		PingTimeout:     5 * time.Second,
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.STDConfig) (net.Conn, error) {
			tlsConn, err := dialer.DialTLSContext(ctx, serverAddr)
			if err != nil {
				return nil, err
			}
			state := tlsConn.ConnectionState()
			if state.NegotiatedProtocol == http2.NextProtoTLS {
				return track(tlsConn), nil
			}
			tlsConn.Close()
			w.fallback.Store(true)
			return nil, errFallback
		},
	}
	w.httpTransport = &http.Transport{
		IdleConnTimeout: 60 * time.Second,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			tlsConn, err := dialer.DialTLSContext(ctx, serverAddr)
			if err != nil {
				return nil, err
			}
			return track(tlsConn), nil
		},
	}
	return w
}

func (h *HTTPSTransportWrapper) RoundTrip(request *http.Request) (*http.Response, error) {
	if h.fallback.Load() {
		return h.httpTransport.RoundTrip(request)
	}
	response, err := h.http2Transport.RoundTrip(request)
	if err != nil {
		if errors.Is(err, errFallback) {
			return h.httpTransport.RoundTrip(request)
		}
		return nil, err
	}
	return response, nil
}

func (h *HTTPSTransportWrapper) CloseIdleConnections() {
	h.http2Transport.CloseIdleConnections()
	h.httpTransport.CloseIdleConnections()
}

// CloseAll forcefully closes every active and idle DoH socket so stuck HTTP/2
// readLoop goroutines are torn down immediately on Reset/Close.
func (h *HTTPSTransportWrapper) CloseAll() {
	h.CloseIdleConnections()
	h.connMu.Lock()
	conns := make([]net.Conn, 0, len(h.activeConns))
	for conn := range h.activeConns {
		conns = append(conns, conn)
	}
	h.activeConns = make(map[net.Conn]struct{})
	h.connMu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

// Clone builds a fresh wrapper with reset HTTP/2 fallback state so a transient
// captive-portal or network glitch never pins DoH onto HTTP/1.1 forever.
func (h *HTTPSTransportWrapper) Clone() *HTTPSTransportWrapper {
	return NewHTTPSTransportWrapper(h.dialer, h.serverAddr)
}
