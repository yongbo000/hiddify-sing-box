package libbox

import (
	"net/netip"
	"os"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
)

type fakeInterfaceFinder struct {
	access     sync.Mutex
	interfaces map[int]control.Interface
}

func (f *fakeInterfaceFinder) Update() error { return nil }

func (f *fakeInterfaceFinder) Interfaces() []control.Interface {
	f.access.Lock()
	defer f.access.Unlock()
	interfaces := make([]control.Interface, 0, len(f.interfaces))
	for _, it := range f.interfaces {
		interfaces = append(interfaces, it)
	}
	return interfaces
}

func (f *fakeInterfaceFinder) ByName(name string) (*control.Interface, error) {
	f.access.Lock()
	defer f.access.Unlock()
	for _, it := range f.interfaces {
		if it.Name == name {
			index := it
			return &index, nil
		}
	}
	return nil, os.ErrNotExist
}

func (f *fakeInterfaceFinder) ByIndex(index int) (*control.Interface, error) {
	f.access.Lock()
	defer f.access.Unlock()
	it, loaded := f.interfaces[index]
	if !loaded {
		return nil, os.ErrNotExist
	}
	return &it, nil
}

func (f *fakeInterfaceFinder) ByAddr(addr netip.Addr) (*control.Interface, error) {
	f.access.Lock()
	defer f.access.Unlock()
	for _, it := range f.interfaces {
		for _, prefix := range it.Addresses {
			if prefix.Addr() == addr {
				index := it
				return &index, nil
			}
		}
	}
	return nil, os.ErrNotExist
}

func (f *fakeInterfaceFinder) set(it control.Interface) {
	f.access.Lock()
	defer f.access.Unlock()
	if f.interfaces == nil {
		f.interfaces = make(map[int]control.Interface)
	}
	f.interfaces[it.Index] = it
}

type fakeNetworkManager struct {
	adapter.NetworkManager
	finder *fakeInterfaceFinder
}

func (m *fakeNetworkManager) InterfaceFinder() control.InterfaceFinder {
	return m.finder
}

func (m *fakeNetworkManager) UpdateInterfaces() error {
	return nil
}

func newTestMonitor() *platformDefaultInterfaceMonitor {
	return &platformDefaultInterfaceMonitor{
		platformInterfaceWrapper: &platformInterfaceWrapper{
			networkManager: &fakeNetworkManager{finder: &fakeInterfaceFinder{}},
		},
		logger: logger.NOP(),
	}
}

func (m *platformDefaultInterfaceMonitor) fakeFinder() *fakeInterfaceFinder {
	return m.networkManager.(*fakeNetworkManager).finder
}

func testInterface(index int, name string, addresses ...string) control.Interface {
	prefixes := make([]netip.Prefix, 0, len(addresses))
	for _, address := range addresses {
		prefixes = append(prefixes, netip.MustParsePrefix(address))
	}
	return control.Interface{
		Index:     index,
		MTU:       1500,
		Name:      name,
		Flags:     0,
		Addresses: prefixes,
	}
}

// Same name / index with identical addresses must not invoke callbacks.
func TestUpdateDefaultInterfaceSameAddresses(t *testing.T) {
	mon := newTestMonitor()
	mon.fakeFinder().set(testInterface(5, "en0", "192.168.1.10/24"))
	var calls int
	mon.RegisterCallback(func(_ *control.Interface, _ int) {
		calls++
	})
	mon.updateDefaultInterface("en0", 5, false, false)
	if calls != 1 {
		t.Fatalf("expected first update to invoke callback once, got %d", calls)
	}
	mon.updateDefaultInterface("en0", 5, false, false)
	if calls != 1 {
		t.Fatalf("expected identical interface to be a no-op, got %d callbacks", calls)
	}
}

// Same name / index with changed addresses (DHCP renewal, WiFi A -> WiFi B)
// must invoke callbacks.
func TestUpdateDefaultInterfaceAddressChanged(t *testing.T) {
	mon := newTestMonitor()
	mon.fakeFinder().set(testInterface(5, "en0", "192.168.1.10/24"))
	var calls int
	var lastAddress string
	mon.RegisterCallback(func(it *control.Interface, _ int) {
		calls++
		if it != nil && len(it.Addresses) > 0 {
			lastAddress = it.Addresses[0].String()
		}
	})
	mon.updateDefaultInterface("en0", 5, false, false)
	if calls != 1 {
		t.Fatalf("expected first update to invoke callback once, got %d", calls)
	}
	mon.fakeFinder().set(testInterface(5, "en0", "192.168.1.20/24"))
	mon.updateDefaultInterface("en0", 5, false, false)
	if calls != 2 {
		t.Fatalf("expected address change to invoke callback, got %d callbacks", calls)
	}
	if lastAddress != "192.168.1.20/24" {
		t.Fatalf("expected updated address, got %q", lastAddress)
	}
}

// Interface index -1 clears the default interface and invokes callbacks
// with nil.
func TestUpdateDefaultInterfaceCleared(t *testing.T) {
	mon := newTestMonitor()
	mon.fakeFinder().set(testInterface(5, "en0", "192.168.1.10/24"))
	mon.updateDefaultInterface("en0", 5, false, false)
	var calls int
	var lastNil bool
	mon.RegisterCallback(func(it *control.Interface, _ int) {
		calls++
		lastNil = it == nil
	})
	mon.updateDefaultInterface("", -1, false, false)
	if calls != 1 {
		t.Fatalf("expected callback once, got %d", calls)
	}
	if !lastNil {
		t.Fatal("expected callback with nil interface")
	}
	if mon.DefaultInterface() != nil {
		t.Fatal("expected default interface to be cleared")
	}
}
