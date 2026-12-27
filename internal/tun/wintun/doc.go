// Package wintun drives Wintun (https://www.wintun.net), the layer 3 TUN
// driver for Windows by WireGuard LLC. The unmodified, signed wintun.dll
// of the release (see SHA256SUMS and scripts/update-wintun.sh) is embedded
// for amd64 and arm64 and loaded from memory with internal/tun/memmod, so
// the client is a single binary. The DLL is used only through the API of
// wintun.h; its licence is in LICENSE.txt. The DLL installs the driver the
// first time an adapter is created, which needs Administrator rights.
package wintun
