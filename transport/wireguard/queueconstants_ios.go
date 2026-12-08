//go:build ios

package wireguard

import "github.com/sagernet/wireguard-go/device"

func init() {
	// Trim WireGuard queue depths and preallocated buffer pools on iOS to stay
	// well within the 50 MiB NetworkExtension Jetsam limit (~1.3 MiB saved per
	// WireGuard endpoint).
	device.QueueOutboundSize = 256
	device.QueueInboundSize = 256
	device.QueueHandshakeSize = 256
	device.PreallocatedBuffersPerPool = 256
}
