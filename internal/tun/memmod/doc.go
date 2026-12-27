// Package memmod loads a DLL from memory, without writing it to disk: it
// maps the image, applies relocations, resolves imports, sets section
// protections, registers exception handlers, runs TLS callbacks and
// DllMain, and looks up exports. The client uses it for the embedded
// wintun.dll.
//
// It is copied from WireGuard for Windows
// (golang.zx2c4.com/wireguard/windows v1.1.1, driver/memmod; MIT licence,
// Copyright (C) 2017-2026 WireGuard LLC, see LICENSE), trimmed to the
// 64-bit architectures (amd64, arm64). Only the build constraints were
// changed.
package memmod
