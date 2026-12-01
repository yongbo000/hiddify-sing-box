package wireguard

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/wireguard-go/device"
	wgTun "github.com/sagernet/wireguard-go/tun"
)

var (
	testPrivateKeyHex = hex.EncodeToString(make([]byte, 32))
	testPublicKeyB64  = base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...))
	testPublicKeyHex  = hex.EncodeToString(append([]byte{1}, make([]byte, 31)...))
)

// stubDialer is only used to build a ClientBind; it never dials.
type stubDialer struct{}

func (d *stubDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return nil, E.New("stub dialer")
}

func (d *stubDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("stub dialer")
}

var _ N.Dialer = (*stubDialer)(nil)

// nullDevice is a minimal wireguard-go tun device: it only exists so
// device.NewDevice can be constructed without a real network stack.
type nullDevice struct {
	events chan wgTun.Event
	closed chan struct{}
	once   sync.Once
}

func newNullDevice() *nullDevice {
	return &nullDevice{
		events: make(chan wgTun.Event, 4),
		closed: make(chan struct{}),
	}
}

func (d *nullDevice) File() *os.File { return nil }

func (d *nullDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	<-d.closed
	return 0, os.ErrClosed
}

func (d *nullDevice) Write(bufs [][]byte, offset int) (int, error) { return len(bufs), nil }

func (d *nullDevice) MTU() (int, error) { return 1420, nil }

func (d *nullDevice) Name() (string, error) { return "null", nil }

func (d *nullDevice) Events() <-chan wgTun.Event { return d.events }

func (d *nullDevice) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

func (d *nullDevice) BatchSize() int { return 1 }

var _ wgTun.Device = (*nullDevice)(nil)

// TestInterfaceUpdatedResolvesDomainPeer verifies that InterfaceUpdated
// re-resolves a domain peer whose IP changed, applies IpcSet to update the peer
// endpoint, and refreshes the single-peer ClientBind connect address. Run with
// -race to validate the new locking.
func TestInterfaceUpdatedResolvesDomainPeer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	newAddress := netip.MustParseAddr("198.51.100.7")
	var resolveAccess sync.Mutex
	var resolveCalls int
	ep := &Endpoint{
		options: EndpointOptions{
			Context: ctx,
			Logger:  logger.NOP(),
			Peers: []PeerOptions{{
				Endpoint:  M.ParseSocksaddrHostPort("wg.example.com", 51820),
				PublicKey: testPublicKeyB64,
				AllowedIPs: []netip.Prefix{
					netip.MustParsePrefix("0.0.0.0/0"),
				},
			}},
			ResolvePeer: func(domain string) (netip.Addr, error) {
				resolveAccess.Lock()
				defer resolveAccess.Unlock()
				resolveCalls++
				return newAddress, nil
			},
		},
		peers: []peerConfig{{
			destination:  M.ParseSocksaddrHostPort("wg.example.com", 51820),
			endpoint:     netip.MustParseAddrPort("203.0.113.9:51820"),
			publicKeyHex: testPublicKeyHex,
			allowedIPs:   []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			keepalive:    25,
		}},
		ipcConf: "private_key=" + testPrivateKeyHex,
	}
	bind := NewClientBind(ctx, ep.options.Logger, &stubDialer{}, true, ep.peers[0].endpoint, [3]uint8{})
	wgDevice := device.NewDevice(ctx, newNullDevice(), bind, &device.Logger{
		Verbosef: func(format string, args ...interface{}) {},
		Errorf:   func(format string, args ...interface{}) {},
	}, 0)
	ep.device = wgDevice
	t.Cleanup(func() {
		ep.Close()
	})
	if err := wgDevice.IpcSet(ep.ipcConf + ep.peers[0].GenerateIpcLines()); err != nil {
		t.Fatal(err)
	}

	ep.InterfaceUpdated()

	deadline := time.Now().Add(5 * time.Second)
	for {
		ep.access.Lock()
		currentEndpoint := ep.peers[0].endpoint
		ep.access.Unlock()
		if currentEndpoint.Addr() == newAddress {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for peer endpoint re-resolve, still %v", currentEndpoint)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Wait for the resolving goroutine to fully finish.
	for ep.resolving.Load() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for resolve goroutine")
		}
		time.Sleep(5 * time.Millisecond)
	}
	resolveAccess.Lock()
	calls := resolveCalls
	resolveAccess.Unlock()
	if calls == 0 {
		t.Fatal("expected ResolvePeer to be called")
	}
	ipc, err := wgDevice.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	expected := "endpoint=" + netip.AddrPortFrom(newAddress, 51820).String()
	if !strings.Contains(ipc, expected) {
		t.Fatalf("expected device state to contain %q, got:\n%s", expected, ipc)
	}
	// The endpoint-only update must not drop the rest of the peer config.
	if !strings.Contains(ipc, "allowed_ip=0.0.0.0/0") {
		t.Fatalf("expected allowed ips to survive the update, got:\n%s", ipc)
	}
	if !strings.Contains(ipc, "persistent_keepalive_interval=25") {
		t.Fatalf("expected keepalive to survive the update, got:\n%s", ipc)
	}
	clientBind, isClientBind := wgDevice.Bind().(*ClientBind)
	if !isClientBind {
		t.Fatalf("expected ClientBind, got %T", wgDevice.Bind())
	}
	clientBind.connAccess.Lock()
	connectAddr := clientBind.connectAddr
	clientBind.connAccess.Unlock()
	if connectAddr.Addr() != newAddress {
		t.Fatalf("expected ClientBind connect addr %v, got %v", newAddress, connectAddr)
	}
}

// TestInterfaceUpdatedAfterClose ensures InterfaceUpdated is a safe no-op after
// Close and never touches a nil device.
func TestInterfaceUpdatedAfterClose(t *testing.T) {
	ep := &Endpoint{
		options: EndpointOptions{Context: context.Background(), Logger: logger.NOP()},
	}
	ep.InterfaceUpdated()
	if err := ep.Close(); err != nil {
		t.Fatal(err)
	}
	ep.InterfaceUpdated()
}
