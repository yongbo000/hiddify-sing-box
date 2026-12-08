// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

//go:build with_gvisor

package tun

const (
	// Cap gVisor TCP send/receive buffers on iOS (applies to WireGuard's user-space
	// TCP stack and any gVisor fallback) so concurrent streams stay well below the
	// 50 MiB NetworkExtension Jetsam budget instead of scaling up to 4 MiB/conn.
	tcpRXBufMinSize = 4 << 10   // 4 KiB
	tcpRXBufDefSize = 128 << 10 // 128 KiB
	tcpRXBufMaxSize = 512 << 10 // 512 KiB

	tcpTXBufMinSize = 4 << 10   // 4 KiB
	tcpTXBufDefSize = 128 << 10 // 128 KiB
	tcpTXBufMaxSize = 512 << 10 // 512 KiB
)
