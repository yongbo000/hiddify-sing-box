package wireguard

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"

	"go4.org/netipx"
)

type Endpoint struct {
	options        EndpointOptions
	peers          []peerConfig
	ipcConf        string
	allowedAddress []netip.Prefix
	tunDevice      Device
	natDevice      NatDevice
	access         sync.Mutex
	device         *device.Device
	allowedIPs     *device.AllowedIPs
	pause          pause.Manager
	pauseCallback  *list.Element[pause.Callback]
	closed         bool
	closeCh        chan struct{}
	resolving      atomic.Bool
}

func NewEndpoint(options EndpointOptions) (*Endpoint, error) {
	if options.PrivateKey == "" {
		return nil, E.New("missing private key")
	}
	privateKeyBytes, err := base64.StdEncoding.DecodeString(options.PrivateKey)
	if err != nil {
		return nil, E.Cause(err, "decode private key")
	}
	privateKey := hex.EncodeToString(privateKeyBytes)
	ipcConf := "private_key=" + privateKey
	if options.ListenPort != 0 {
		ipcConf += "\nlisten_port=" + F.ToString(options.ListenPort)
	}
	var peers []peerConfig
	for peerIndex, rawPeer := range options.Peers {
		peer := peerConfig{
			allowedIPs: rawPeer.AllowedIPs,
			keepalive:  rawPeer.PersistentKeepaliveInterval,
		}
		if rawPeer.Endpoint.Addr.IsValid() {
			peer.endpoint = rawPeer.Endpoint.AddrPort()
		} else if rawPeer.Endpoint.IsFqdn() {
			peer.destination = rawPeer.Endpoint
		}
		publicKeyBytes, err := base64.StdEncoding.DecodeString(rawPeer.PublicKey)
		if err != nil {
			return nil, E.Cause(err, "decode public key for peer ", peerIndex)
		}
		peer.publicKeyHex = hex.EncodeToString(publicKeyBytes)
		if rawPeer.PreSharedKey != "" {
			preSharedKeyBytes, err := base64.StdEncoding.DecodeString(rawPeer.PreSharedKey)
			if err != nil {
				return nil, E.Cause(err, "decode pre shared key for peer ", peerIndex)
			}
			peer.preSharedKeyHex = hex.EncodeToString(preSharedKeyBytes)
		}
		if len(rawPeer.AllowedIPs) == 0 {
			return nil, E.New("missing allowed ips for peer ", peerIndex)
		}
		if len(rawPeer.Reserved) > 0 {
			if len(rawPeer.Reserved) != 3 {
				return nil, E.New("invalid reserved value for peer ", peerIndex, ", required 3 bytes, got ", len(peer.reserved))
			}
			copy(peer.reserved[:], rawPeer.Reserved[:])
		}
		peers = append(peers, peer)
	}
	var allowedPrefixBuilder netipx.IPSetBuilder
	for _, peer := range options.Peers {
		for _, prefix := range peer.AllowedIPs {
			allowedPrefixBuilder.AddPrefix(prefix)
		}
	}
	allowedIPSet, err := allowedPrefixBuilder.IPSet()
	if err != nil {
		return nil, err
	}
	allowedAddresses := allowedIPSet.Prefixes()
	if options.MTU == 0 {
		options.MTU = 1408
	}
	if C.IsIos && options.Workers == 0 {
		options.Workers = 2
	}
	deviceOptions := DeviceOptions{
		Context:        options.Context,
		Logger:         options.Logger,
		System:         options.System,
		Handler:        options.Handler,
		UDPTimeout:     options.UDPTimeout,
		CreateDialer:   options.CreateDialer,
		Name:           options.Name,
		MTU:            options.MTU,
		Address:        options.Address,
		AllowedAddress: allowedAddresses,
	}
	tunDevice, err := NewDevice(deviceOptions)
	if err != nil {
		return nil, E.Cause(err, "create WireGuard device")
	}
	natDevice, isNatDevice := tunDevice.(NatDevice)
	if !isNatDevice {
		natDevice = NewNATDevice(options.Context, options.Logger, tunDevice)
	}
	return &Endpoint{
		options:        options,
		peers:          peers,
		ipcConf:        ipcConf,
		allowedAddress: allowedAddresses,
		tunDevice:      tunDevice,
		natDevice:      natDevice,
		closeCh:        make(chan struct{}),
	}, nil
}

func (e *Endpoint) Start(resolve bool) error {
	e.access.Lock()
	peers := append([]peerConfig(nil), e.peers...)
	e.access.Unlock()
	if common.Any(peers, func(peer peerConfig) bool {
		return !peer.endpoint.IsValid() && peer.destination.IsFqdn()
	}) {
		if !resolve {
			return nil
		}
		for peerIndex, peer := range peers {
			if peer.endpoint.IsValid() || !peer.destination.IsFqdn() {
				continue
			}
			destinationAddress, err := e.options.ResolvePeer(peer.destination.Fqdn)
			if err != nil {
				return E.Cause(err, "resolve endpoint domain for peer[", peerIndex, "]: ", peer.destination)
			}
			peers[peerIndex].endpoint = netip.AddrPortFrom(destinationAddress, peer.destination.Port)
		}
	} else if resolve {
		return nil
	}
	var bind conn.Bind
	wgListener, isWgListener := common.Cast[dialer.WireGuardListener](e.options.Dialer)
	if isWgListener {
		bind = conn.NewStdNetBind(wgListener.WireGuardControl())
	} else {
		var (
			isConnect   bool
			connectAddr netip.AddrPort
			reserved    [3]uint8
		)
		if len(peers) == 1 && peers[0].endpoint.IsValid() {
			isConnect = true
			connectAddr = peers[0].endpoint
			reserved = peers[0].reserved
		}
		bind = NewClientBind(e.options.Context, e.options.Logger, e.options.Dialer, isConnect, connectAddr, reserved)
	}
	if isWgListener || len(peers) > 1 {
		for _, peer := range peers {
			if peer.reserved != [3]uint8{} {
				bind.SetReservedForEndpoint(peer.endpoint, peer.reserved)
			}
		}
	}
	err := e.tunDevice.Start()
	if err != nil {
		return err
	}
	logger := &device.Logger{
		Verbosef: func(format string, args ...interface{}) {
			e.options.Logger.Debug(fmt.Sprintf(strings.ToLower(format), args...))
		},
		Errorf: func(format string, args ...interface{}) {
			e.options.Logger.Error(fmt.Sprintf(strings.ToLower(format), args...))
		},
	}
	var deviceInput Device
	if e.natDevice != nil {
		deviceInput = e.natDevice
	} else {
		deviceInput = e.tunDevice
	}
	wgDevice := device.NewDevice(e.options.Context, deviceInput, bind, logger, e.options.Workers)
	e.tunDevice.SetDevice(wgDevice)
	ipcConf := e.ipcConf
	for _, peer := range peers {
		ipcConf += peer.GenerateIpcLines()
	}
	err = wgDevice.IpcSet(ipcConf)
	if err != nil {
		wgDevice.Close()
		return E.Cause(err, "setup wireguard: \n", ipcConf)
	}
	allowedIPs := (*device.AllowedIPs)(unsafe.Pointer(reflect.Indirect(reflect.ValueOf(wgDevice)).FieldByName("allowedips").UnsafeAddr()))
	pauseManager := service.FromContext[pause.Manager](e.options.Context)
	var pauseCallback *list.Element[pause.Callback]
	if pauseManager != nil {
		pauseCallback = pauseManager.RegisterCallback(e.onPauseUpdated)
	}
	e.access.Lock()
	e.peers = peers
	e.device = wgDevice
	e.allowedIPs = allowedIPs
	e.pause = pauseManager
	e.pauseCallback = pauseCallback
	e.access.Unlock()
	return nil
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	return e.tunDevice.DialContext(ctx, network, destination)
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	return e.tunDevice.ListenPacket(ctx, destination)
}

func (e *Endpoint) Close() error {
	e.access.Lock()
	if e.closed {
		e.access.Unlock()
		return nil
	}
	e.closed = true
	if e.closeCh != nil {
		close(e.closeCh)
	}
	dev := e.device
	e.device = nil
	e.allowedIPs = nil
	pauseManager := e.pause
	pauseCallback := e.pauseCallback
	e.pauseCallback = nil
	e.access.Unlock()
	// Never hold e.access while calling into wireguard-go: device.Close waits
	// for internal goroutines which may call back into the bind.
	if dev != nil {
		dev.Close()
	}
	if pauseManager != nil && pauseCallback != nil {
		pauseManager.UnregisterCallback(pauseCallback)
	}
	return nil
}

func (e *Endpoint) Lookup(address netip.Addr) *device.Peer {
	// Hold e.access for the lookup itself: Close clears e.allowedIPs under the
	// same lock, so the table can never be consulted after the device is torn
	// down. allowedips.Lookup only takes its own radix-tree mutex and never
	// calls back into this endpoint, so there is no lock inversion.
	e.access.Lock()
	defer e.access.Unlock()
	if e.allowedIPs == nil {
		return nil
	}
	return e.allowedIPs.Lookup(address.AsSlice())
}

func (e *Endpoint) NewDirectRouteConnection(metadata adapter.InboundContext, routeContext tun.DirectRouteContext, timeout time.Duration) (tun.DirectRouteDestination, error) {
	if e.natDevice == nil {
		return nil, os.ErrInvalid
	}
	return e.natDevice.CreateDestination(metadata, routeContext, timeout)
}

func (e *Endpoint) onPauseUpdated(event int) {
	e.access.Lock()
	dev := e.device
	closed := e.closed
	e.access.Unlock()
	if dev == nil || closed {
		return
	}
	switch event {
	case pause.EventDevicePaused, pause.EventNetworkPause:
		_ = dev.Down()
	case pause.EventDeviceWake, pause.EventNetworkWake:
		_ = dev.Up()
	}
}

// InterfaceUpdated re-binds the WireGuard UDP socket after a network switch and
// re-resolves domain peers so roaming between WiFi and cellular recovers in one
// round trip instead of waiting for the next handshake timeout.
func (e *Endpoint) InterfaceUpdated() {
	e.access.Lock()
	if e.closed || e.device == nil {
		e.access.Unlock()
		return
	}
	dev := e.device
	hasFqdnPeer := common.Any(e.peers, func(peer peerConfig) bool {
		return peer.destination.IsFqdn()
	})
	e.access.Unlock()
	// Do not hold e.access while calling into wireguard-go: BindUpdate and
	// IpcSet take internal device locks which may be held by goroutines that
	// call back into this endpoint.
	if err := dev.BindUpdate(); err != nil {
		e.options.Logger.Warn("wireguard bind update: ", err)
	}
	dev.SendKeepalivesToPeersWithCurrentKeypair()
	if !hasFqdnPeer || e.options.ResolvePeer == nil {
		return
	}
	if !e.resolving.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer e.resolving.Store(false)
		e.resolvePeers()
	}()
}

func (e *Endpoint) resolvePeers() {
	retryDelays := []time.Duration{0, time.Second, 3 * time.Second, 8 * time.Second}
	for _, delay := range retryDelays {
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-e.closeCh:
				timer.Stop()
				return
			case <-e.options.Context.Done():
				timer.Stop()
				return
			}
		}
		if e.resolvePeersOnce() {
			return
		}
	}
}

func (e *Endpoint) resolvePeersOnce() bool {
	e.access.Lock()
	if e.closed || e.device == nil {
		e.access.Unlock()
		return true
	}
	dev := e.device
	peers := make([]peerConfig, len(e.peers))
	copy(peers, e.peers)
	e.access.Unlock()
	type peerUpdate struct {
		index    int
		endpoint netip.AddrPort
		reserved [3]uint8
		ipc      string
	}
	var updates []peerUpdate
	allResolved := true
	for peerIndex, peer := range peers {
		if !peer.destination.IsFqdn() {
			continue
		}
		resolvedAddress, err := e.options.ResolvePeer(peer.destination.Fqdn)
		if err != nil {
			allResolved = false
			e.options.Logger.Warn("wireguard resolve peer ", peer.destination, ": ", err)
			continue
		}
		newEndpoint := netip.AddrPortFrom(resolvedAddress, peer.destination.Port)
		if peer.endpoint == newEndpoint {
			continue
		}
		updates = append(updates, peerUpdate{
			index:    peerIndex,
			endpoint: newEndpoint,
			reserved: peer.reserved,
			// update_only guarantees a resolution race can never create a
			// duplicate peer, and sending only endpoint keeps the configured
			// allowed_ips / preshared_key / keepalive intact.
			ipc: "public_key=" + peer.publicKeyHex + "\nupdate_only=true\nendpoint=" + newEndpoint.String() + "\n",
		})
	}
	if len(updates) == 0 {
		return allResolved
	}
	e.access.Lock()
	if e.closed || e.device == nil || e.device != dev {
		e.access.Unlock()
		return true
	}
	for _, update := range updates {
		e.peers[update.index].endpoint = update.endpoint
	}
	singlePeer := len(e.peers) == 1
	e.access.Unlock()
	if singlePeer {
		if clientBind, isClientBind := dev.Bind().(*ClientBind); isClientBind && len(updates) == 1 {
			clientBind.UpdateConnectAddr(updates[0].endpoint)
		}
	}
	for _, update := range updates {
		if update.reserved != [3]uint8{} {
			dev.Bind().SetReservedForEndpoint(update.endpoint, update.reserved)
		}
		if err := dev.IpcSet(update.ipc); err != nil {
			e.options.Logger.Warn("wireguard update peer endpoint: ", err)
			continue
		}
	}
	dev.SendKeepalivesToPeersWithCurrentKeypair()
	return allResolved
}

type peerConfig struct {
	destination     M.Socksaddr
	endpoint        netip.AddrPort
	publicKeyHex    string
	preSharedKeyHex string
	allowedIPs      []netip.Prefix
	keepalive       uint16
	reserved        [3]uint8
}

func (c peerConfig) GenerateIpcLines() string {
	ipcLines := "\npublic_key=" + c.publicKeyHex
	if c.endpoint.IsValid() {
		ipcLines += "\nendpoint=" + c.endpoint.String()
	}
	if c.preSharedKeyHex != "" {
		ipcLines += "\npreshared_key=" + c.preSharedKeyHex
	}
	for _, allowedIP := range c.allowedIPs {
		ipcLines += "\nallowed_ip=" + allowedIP.String()
	}
	if c.keepalive > 0 {
		ipcLines += "\npersistent_keepalive_interval=" + F.ToString(c.keepalive)
	}
	return ipcLines
}

func (e *Endpoint) IsReady() bool {
	e.access.Lock()
	dev := e.device
	e.access.Unlock()
	if dev == nil {
		return false
	}
	return dev.IsUnderLoad()
}
