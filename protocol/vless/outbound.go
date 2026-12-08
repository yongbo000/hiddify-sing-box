package vless

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-vmess/packetaddr"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.VLESSOutboundOptions](registry, C.TypeVLESS, NewOutbound)
}

type Outbound struct {
	outbound.Adapter
	logger     logger.ContextLogger
	dialer     N.Dialer
	client     *vless.Client
	serverAddr M.Socksaddr
	tlsConfig  tls.Config
	tlsDialer  tls.Dialer
	packetAddr bool
	xudp       bool
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.VLESSOutboundOptions) (adapter.Outbound, error) {
	// This slim build only supports standard VLESS over TCP with optional
	// TLS/Reality and XTLS-Vision. V2Ray transports and multiplexing pull in
	// large dependency trees (notably quic-go via v2rayxhttp) and are rejected
	// explicitly instead of being silently ignored.
	if options.Transport != nil {
		return nil, E.New("transport is disabled in this slim build: ", options.Transport.Type)
	}
	if options.Multiplex != nil && options.Multiplex.Enabled {
		return nil, E.New("multiplex is disabled in this slim build")
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	outbound := &Outbound{
		Adapter:    outbound.NewAdapterWithDialerOptions(C.TypeVLESS, tag, options.Network.Build(), options.DialerOptions),
		logger:     logger,
		dialer:     outboundDialer,
		serverAddr: options.ServerOptions.Build(),
	}
	if options.TLS != nil {
		outbound.tlsConfig, err = tls.NewClientWithOptions(tls.ClientOptions{
			Context:        ctx,
			Logger:         logger,
			ServerAddress:  options.Server,
			Options:        common.PtrValueOrDefault(options.TLS),
			KTLSCompatible: options.Flow == "",
		})
		if err != nil {
			return nil, err
		}
		outbound.tlsDialer = tls.NewDialer(outboundDialer, outbound.tlsConfig)
	}
	if options.PacketEncoding == nil {
		outbound.xudp = true
	} else {
		switch *options.PacketEncoding {
		case "":
		case "packetaddr":
			outbound.packetAddr = true
		case "xudp":
			outbound.xudp = true
		default:
			return nil, E.New("unknown packet encoding: ", options.PacketEncoding)
		}
	}
	outbound.client, err = vless.NewClient(options.UUID, options.Flow, logger)
	if err != nil {
		return nil, err
	}
	return outbound, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	return (*vlessDialer)(h).DialContext(ctx, network, destination)
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return (*vlessDialer)(h).ListenPacket(ctx, destination)
}

func (h *Outbound) InterfaceUpdated() {
}

func (h *Outbound) Close() error {
	return nil
}

type vlessDialer Outbound

func (h *vlessDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	conn, err := h.dialServer(ctx)
	if err != nil {
		return nil, err
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		earlyConn, err := h.client.DialEarlyConn(conn, destination)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		return earlyConn, nil
	case N.NetworkUDP:
		if h.xudp {
			earlyConn, err := h.client.DialEarlyXUDPPacketConn(conn, destination)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			return earlyConn, nil
		} else if h.packetAddr {
			if destination.IsFqdn() {
				_ = conn.Close()
				return nil, E.New("packetaddr: domain destination is not supported")
			}
			packetConn, err := h.client.DialEarlyPacketConn(conn, M.Socksaddr{Fqdn: packetaddr.SeqPacketMagicAddress})
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			return bufio.NewBindPacketConn(packetaddr.NewConn(packetConn, destination), destination), nil
		} else {
			earlyConn, err := h.client.DialEarlyPacketConn(conn, destination)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			return earlyConn, nil
		}
	default:
		_ = conn.Close()
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *vlessDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	conn, err := h.dialServer(ctx)
	if err != nil {
		common.Close(conn)
		return nil, err
	}
	if h.xudp {
		earlyConn, err := h.client.DialEarlyXUDPPacketConn(conn, destination)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		return earlyConn, nil
	} else if h.packetAddr {
		if destination.IsFqdn() {
			_ = conn.Close()
			return nil, E.New("packetaddr: domain destination is not supported")
		}
		packetConn, err := h.client.DialEarlyPacketConn(conn, M.Socksaddr{Fqdn: packetaddr.SeqPacketMagicAddress})
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		return packetaddr.NewConn(packetConn, destination), nil
	} else {
		earlyConn, err := h.client.DialEarlyPacketConn(conn, destination)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		return earlyConn, nil
	}
}

func (h *vlessDialer) dialServer(ctx context.Context) (net.Conn, error) {
	if h.tlsDialer != nil {
		return h.tlsDialer.DialTLSContext(ctx, h.serverAddr)
	}
	return h.dialer.DialContext(ctx, N.NetworkTCP, h.serverAddr)
}
