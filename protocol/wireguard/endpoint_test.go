package wireguard

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

var _ adapter.InterfaceUpdateListener = (*Endpoint)(nil)

func TestPersistentKeepaliveDefault(t *testing.T) {
	clientPeer := option.WireGuardPeer{
		Address: "wg.example.com",
		Port:    51820,
	}
	options := peerOptionsFromOption(clientPeer)
	if options.PersistentKeepaliveInterval != defaultPersistentKeepalive {
		t.Fatalf("expected keepalive %d, got %d", defaultPersistentKeepalive, options.PersistentKeepaliveInterval)
	}
	if defaultPersistentKeepalive != 25 {
		t.Fatalf("expected default keepalive 25, got %d", defaultPersistentKeepalive)
	}
}

func TestPersistentKeepaliveExplicitPreserved(t *testing.T) {
	clientPeer := option.WireGuardPeer{
		Address:                     "wg.example.com",
		Port:                        51820,
		PersistentKeepaliveInterval: 15,
	}
	options := peerOptionsFromOption(clientPeer)
	if options.PersistentKeepaliveInterval != 15 {
		t.Fatalf("expected explicit keepalive 15, got %d", options.PersistentKeepaliveInterval)
	}
}

func TestPersistentKeepaliveServerPeerUnchanged(t *testing.T) {
	// A peer without a configured remote endpoint (server side) must stay 0.
	serverPeer := option.WireGuardPeer{PublicKey: "key"}
	options := peerOptionsFromOption(serverPeer)
	if options.PersistentKeepaliveInterval != 0 {
		t.Fatalf("expected server peer keepalive 0, got %d", options.PersistentKeepaliveInterval)
	}
	if options.Endpoint.IsValid() {
		t.Fatalf("expected invalid endpoint, got %v", options.Endpoint)
	}
	_ = netip.AddrPort{}
}
