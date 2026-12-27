// Package offload implements TUN segmentation offloads for Linux: it
// splits the superpackets a TUN device with IFF_VNET_HDR returns (GSO) and
// coalesces packets into superpackets before writing (GRO), with the
// checksum work both need.
//
// It is adapted from wireguard-go (golang.zx2c4.com/wireguard, tun/
// offload_linux.go, tun/checksum.go and handleVirtioRead from
// tun/tun_linux.go; MIT licence, Copyright (C) 2017-2025 WireGuard LLC,
// see LICENSE). Changes: the package name, constants defined here instead
// of taken from golang.org/x/sys/unix and wireguard-go's conn package so
// that it builds (and its tests run) on every platform, and the exported
// API in api.go.
package offload

// Constants from linux/virtio_net.h, linux/in.h and wireguard-go's conn.
const (
	ipprotoTCP = 6
	ipprotoUDP = 17
	ipprotoGRE = 47

	virtioNetHdrFNeedsCsum = 0x1
	virtioNetHdrGSONone    = 0x0
	virtioNetHdrGSOTCPv4   = 0x1
	virtioNetHdrGSOTCPv6   = 0x4
	virtioNetHdrGSOUDPL4   = 0x5

	// IdealBatchSize is the number of packets handled in one batch.
	IdealBatchSize = 128
)
