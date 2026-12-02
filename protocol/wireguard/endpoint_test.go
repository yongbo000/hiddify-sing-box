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

// ---------------------------------------------------------------------------
// Full-range AllowedIPs detection (full tunnel vs split tunnel)
// ---------------------------------------------------------------------------

func peerWithAllowedIPs(cidrs ...string) option.WireGuardPeer {
	peer := option.WireGuardPeer{}
	for _, cidr := range cidrs {
		peer.AllowedIPs = append(peer.AllowedIPs, netip.MustParsePrefix(cidr))
	}
	return peer
}

func TestHasFullRangeAllowedIPs(t *testing.T) {
	tests := []struct {
		name  string
		peers []option.WireGuardPeer
		want  bool
	}{
		{
			name:  "IPv4 default route",
			peers: []option.WireGuardPeer{peerWithAllowedIPs("0.0.0.0/0")},
			want:  true,
		},
		{
			name:  "IPv6 default route",
			peers: []option.WireGuardPeer{peerWithAllowedIPs("::/0")},
			want:  true,
		},
		{
			name:  "IPv4 split into two /1 halves",
			peers: []option.WireGuardPeer{peerWithAllowedIPs("0.0.0.0/1", "128.0.0.0/1")},
			want:  true,
		},
		{
			name:  "IPv6 split into two /1 halves",
			peers: []option.WireGuardPeer{peerWithAllowedIPs("::/1", "8000::/1")},
			want:  true,
		},
		{
			name:  "halves spread across peers",
			peers: []option.WireGuardPeer{peerWithAllowedIPs("0.0.0.0/1"), peerWithAllowedIPs("128.0.0.0/1")},
			want:  true,
		},
		{
			name:  "restricted LAN range",
			peers: []option.WireGuardPeer{peerWithAllowedIPs("10.0.0.0/8")},
			want:  false,
		},
		{
			name:  "single IPv4 /1 half only",
			peers: []option.WireGuardPeer{peerWithAllowedIPs("0.0.0.0/1")},
			want:  false,
		},
		{
			name:  "single IPv6 /1 half only",
			peers: []option.WireGuardPeer{peerWithAllowedIPs("8000::/1")},
			want:  false,
		},
		{
			name:  "no peers",
			peers: nil,
			want:  false,
		},
		{
			name:  "empty AllowedIPs",
			peers: []option.WireGuardPeer{{PublicKey: "key"}},
			want:  false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hasFullRangeAllowedIPs(test.peers); got != test.want {
				t.Fatalf("hasFullRangeAllowedIPs() = %v, want %v", got, test.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// LocalIP
// ---------------------------------------------------------------------------

func TestEndpointLocalIP(t *testing.T) {
	tests := []struct {
		name      string
		addresses []netip.Prefix
		want      string
	}{
		{
			name:      "prefers IPv4 over IPv6",
			addresses: []netip.Prefix{netip.MustParsePrefix("fd00::2/128"), netip.MustParsePrefix("10.0.0.2/32")},
			want:      "10.0.0.2",
		},
		{
			name:      "IPv6-only fallback",
			addresses: []netip.Prefix{netip.MustParsePrefix("fd00::2/128")},
			want:      "fd00::2",
		},
		{
			name:      "IPv4-mapped address is unmapped",
			addresses: []netip.Prefix{netip.MustParsePrefix("::ffff:10.0.0.9/128")},
			want:      "10.0.0.9",
		},
		{
			name:      "empty",
			addresses: nil,
			want:      "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			endpoint := &Endpoint{localAddresses: test.addresses}
			if got := endpoint.LocalIP(); got != test.want {
				t.Fatalf("LocalIP() = %q, want %q", got, test.want)
			}
		})
	}
}

// A restricted endpoint must report itself ready as soon as the device has
// started, without waiting for a readiness probe that can never succeed.
func TestSplitTunnelSkipURLTest(t *testing.T) {
	endpoint := &Endpoint{fullRange: false}
	if !endpoint.SkipURLTest() {
		t.Fatal("SkipURLTest() = false, want true for a restricted endpoint")
	}
	full := &Endpoint{fullRange: true}
	if full.SkipURLTest() {
		t.Fatal("SkipURLTest() = true, want false for a full-range endpoint")
	}
}
