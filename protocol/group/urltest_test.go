package group

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type stubOutbound struct {
	outbound.Adapter
}

func newStubOutbound(tag string) *stubOutbound {
	return &stubOutbound{
		Adapter: outbound.NewAdapter("stub", tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
	}
}

func (s *stubOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return nil, nil
}

func (s *stubOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, nil
}

func TestURLTestGroupSelectIgnoresMaxDelayWraparound(t *testing.T) {
	history := urltest.NewHistoryStorage()
	dead := newStubOutbound("dead-node")
	healthy := newStubOutbound("healthy-node")

	history.StoreURLTestHistory(dead.Tag(), &adapter.URLTestHistory{
		Time:  time.Now(),
		Delay: 65535,
	})
	history.StoreURLTestHistory(healthy.Tag(), &adapter.URLTestHistory{
		Time:  time.Now(),
		Delay: 120,
	})

	g := &URLTestGroup{
		ctx:       context.Background(),
		logger:    logger.NOP(),
		outbounds: []adapter.Outbound{dead, healthy},
		tolerance: 50,
		history:   history,
		close:     make(chan struct{}),
	}
	// Simulate the dead node previously being selected before its delay became 65535.
	g.selectedOutboundTCP.Store(dead)

	selected, exists := g.Select(N.NetworkTCP)
	if !exists || selected == nil {
		t.Fatal("expected a healthy outbound to be selected")
	}
	if selected.Tag() != healthy.Tag() {
		t.Fatalf("expected %q (120ms) to beat %q (65535ms), got %q", healthy.Tag(), dead.Tag(), selected.Tag())
	}

	// Zero delay must also be ignored as an invalid/untested measurement.
	history.StoreURLTestHistory(dead.Tag(), &adapter.URLTestHistory{
		Time:  time.Now(),
		Delay: 0,
	})
	g.selectedOutboundTCP.Store(dead)
	selected, exists = g.Select(N.NetworkTCP)
	if !exists || selected == nil || selected.Tag() != healthy.Tag() {
		t.Fatalf("expected %q to beat zero-delay outbound, got %v", healthy.Tag(), selected)
	}
}
