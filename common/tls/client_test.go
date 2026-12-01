package tls

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

// deadlineRecordingConfig implements aTLS.Config + aTLS.ConfigCompat and
// records the deadline of the context used for the handshake before blocking
// until it expires. It simulates a peer that accepts TCP but never responds.
type deadlineRecordingConfig struct {
	access       sync.Mutex
	deadline     time.Time
	hasDeadline  bool
	handshakeErr error
}

func (c *deadlineRecordingConfig) ServerName() string               { return "example.com" }
func (c *deadlineRecordingConfig) SetServerName(serverName string)  {}
func (c *deadlineRecordingConfig) NextProtos() []string             { return nil }
func (c *deadlineRecordingConfig) SetNextProtos(nextProto []string) {}
func (c *deadlineRecordingConfig) STDConfig() (*tls.Config, error)  { return &tls.Config{}, nil }
func (c *deadlineRecordingConfig) Client(conn net.Conn) (aTLS.Conn, error) {
	return nil, nil
}
func (c *deadlineRecordingConfig) Clone() aTLS.Config {
	return &deadlineRecordingConfig{}
}

func (c *deadlineRecordingConfig) ClientHandshake(ctx context.Context, conn net.Conn) (aTLS.Conn, error) {
	c.access.Lock()
	c.deadline, c.hasDeadline = ctx.Deadline()
	c.access.Unlock()
	// Do not block for the full TCPTimeout here: the real silent-server
	// promptness is covered by TestDialTLSContextRealSilentServer.
	return nil, context.DeadlineExceeded
}

func listenSilentServer(t *testing.T) (net.Listener, M.Socksaddr) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		listener.Close()
	})
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			// Accept and keep the connection open without ever sending a
			// ServerHello, simulating a dropped/delayed handshake.
			_ = conn
		}
	}()
	address := M.SocksaddrFromNetIP(listener.Addr().(*net.TCPAddr).AddrPort())
	return listener, address
}

func TestDialTLSContextSetsHandshakeDeadline(t *testing.T) {
	_, destination := listenSilentServer(t)
	config := &deadlineRecordingConfig{}
	dialer := NewDialer(N.SystemDialer, config)
	start := time.Now()
	_, err := dialer.DialTLSContext(context.Background(), destination)
	if err == nil {
		t.Fatal("expected handshake to fail")
	}
	config.access.Lock()
	hasDeadline := config.hasDeadline
	deadline := config.deadline
	config.access.Unlock()
	if !hasDeadline {
		t.Fatal("expected handshake context to have a deadline")
	}
	expected := time.Until(deadline)
	if expected > C.TCPTimeout || expected < C.TCPTimeout-time.Minute {
		t.Fatalf("handshake deadline %v not derived from TCPTimeout %v", expected, C.TCPTimeout)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("handshake did not return promptly, took %v", elapsed)
	}
}

func TestDialTLSContextRespectsShorterCallerDeadline(t *testing.T) {
	_, destination := listenSilentServer(t)
	config := &deadlineRecordingConfig{}
	dialer := NewDialer(N.SystemDialer, config)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := dialer.DialTLSContext(ctx, destination)
	if err == nil {
		t.Fatal("expected handshake to fail")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("handshake ignored shorter caller deadline, took %v", elapsed)
	}
}

// TestDialTLSContextRealSilentServer exercises the real TLS stack against a
// server that accepts the connection and never replies, with a short caller
// deadline: it must return promptly instead of hanging.
func TestDialTLSContextRealSilentServer(t *testing.T) {
	_, destination := listenSilentServer(t)
	config := &STDClientConfig{config: &tls.Config{ServerName: "example.com", InsecureSkipVerify: true}}
	dialer := NewDialer(N.SystemDialer, config)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := dialer.DialTLSContext(ctx, destination)
	if err == nil {
		t.Fatal("expected handshake to fail")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("handshake did not fail promptly, took %v", elapsed)
	}
}

var _ aTLS.ConfigCompat = (*deadlineRecordingConfig)(nil)
