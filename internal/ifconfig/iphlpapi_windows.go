//go:build windows

package ifconfig

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// IP Helper functions that golang.org/x/sys/windows does not wrap.
var (
	iphlpapi                            = windows.NewLazySystemDLL("iphlpapi.dll")
	procConvertInterfaceAliasToLuid     = iphlpapi.NewProc("ConvertInterfaceAliasToLuid")
	procInitializeIpForwardEntry        = iphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2           = iphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2           = iphlpapi.NewProc("DeleteIpForwardEntry2")
	procInitializeUnicastIpAddressEntry = iphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIpAddressEntry     = iphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procInitializeIpInterfaceEntry      = iphlpapi.NewProc("InitializeIpInterfaceEntry")
	procSetIpInterfaceEntry             = iphlpapi.NewProc("SetIpInterfaceEntry")
)

// netioCall calls an IP Helper function returning a NETIO_STATUS (a Win32
// error code; 0 is success).
func netioCall(p *windows.LazyProc, args ...uintptr) error {
	if err := p.Find(); err != nil {
		return err
	}
	r, _, _ := syscall.SyscallN(p.Addr(), args...)
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// luidOf returns the LUID of the interface with this name (its alias).
func luidOf(ifname string) (uint64, error) {
	alias, err := windows.UTF16PtrFromString(ifname)
	if err != nil {
		return 0, err
	}
	var luid uint64
	if err := netioCall(procConvertInterfaceAliasToLuid, uintptr(unsafe.Pointer(alias)), uintptr(unsafe.Pointer(&luid))); err != nil {
		return 0, err
	}
	return luid, nil
}

// putSockaddrInet writes a into a SOCKADDR_INET (28 bytes): family, port,
// then for IPv4 the address at 4, for IPv6 flow info at 4 and the address
// at 8.
func putSockaddrInet(sa *windows.RawSockaddrInet, a netip.Addr) {
	*sa = windows.RawSockaddrInet{}
	b := (*[28]byte)(unsafe.Pointer(sa))
	if a.Is4() {
		binary.LittleEndian.PutUint16(b[0:], windows.AF_INET)
		v := a.As4()
		copy(b[4:8], v[:])
	} else {
		binary.LittleEndian.PutUint16(b[0:], windows.AF_INET6)
		v := a.As16()
		copy(b[8:24], v[:])
	}
}

// SetMTU sets the interface MTU for IPv4 and IPv6.
func SetMTU(ifname string, mtu int) error {
	luid, err := luidOf(ifname)
	if err != nil {
		return opError("set MTU", ifname, err)
	}
	for _, fam := range []uint16{windows.AF_INET, windows.AF_INET6} {
		var row windows.MibIpInterfaceRow
		netioCall(procInitializeIpInterfaceEntry, uintptr(unsafe.Pointer(&row)))
		row.Family, row.InterfaceLuid = fam, luid
		if err := windows.GetIpInterfaceEntry(&row); err != nil {
			if fam == windows.AF_INET6 && errors.Is(err, windows.ERROR_NOT_FOUND) {
				continue // IPv6 is disabled on the interface
			}
			return opError("set MTU", ifname, err)
		}
		row.NlMtu = uint32(mtu)
		if fam == windows.AF_INET {
			row.SitePrefixLength = 0 // must be 0 for IPv4
		}
		if err := netioCall(procSetIpInterfaceEntry, uintptr(unsafe.Pointer(&row))); err != nil {
			return opError("set MTU", ifname, err)
		}
	}
	return nil
}

// LUID returns the LUID of the interface with this name (its alias).
func LUID(ifname string) (uint64, error) { return luidOf(ifname) }

// SetMetric sets the interface metric for IPv4 and IPv6 (no longer
// automatic): a low one makes its DNS servers the first asked.
func SetMetric(ifname string, metric int) error {
	luid, err := luidOf(ifname)
	if err != nil {
		return opError("set metric", ifname, err)
	}
	for _, fam := range []uint16{windows.AF_INET, windows.AF_INET6} {
		var row windows.MibIpInterfaceRow
		netioCall(procInitializeIpInterfaceEntry, uintptr(unsafe.Pointer(&row)))
		row.Family, row.InterfaceLuid = fam, luid
		if err := windows.GetIpInterfaceEntry(&row); err != nil {
			if fam == windows.AF_INET6 && errors.Is(err, windows.ERROR_NOT_FOUND) {
				continue // IPv6 is disabled on the interface
			}
			return opError("set metric", ifname, err)
		}
		row.UseAutomaticMetric, row.Metric = 0, uint32(metric)
		if fam == windows.AF_INET {
			row.SitePrefixLength = 0 // must be 0 for IPv4
		}
		if err := netioCall(procSetIpInterfaceEntry, uintptr(unsafe.Pointer(&row))); err != nil {
			return opError("set metric", ifname, err)
		}
	}
	return nil
}

// SetUp does nothing: a Wintun adapter is up while its session runs.
func SetUp(string) error { return nil }

// AddAddr adds p (address and prefix length) to the interface.
func AddAddr(ifname string, p netip.Prefix) error {
	if err := validPrefix(p); err != nil {
		return opError("add address", ifname, err)
	}
	luid, err := luidOf(ifname)
	if err == nil {
		var row windows.MibUnicastIpAddressRow
		netioCall(procInitializeUnicastIpAddressEntry, uintptr(unsafe.Pointer(&row)))
		putSockaddrInet((*windows.RawSockaddrInet)(unsafe.Pointer(&row.Address)), p.Addr())
		row.InterfaceLuid = luid
		row.OnLinkPrefixLength = uint8(p.Bits())
		row.DadState = 4 // IpDadStatePreferred: usable at once
		err = netioCall(procCreateUnicastIpAddressEntry, uintptr(unsafe.Pointer(&row)))
		if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			err = nil
		}
	}
	if err != nil {
		return opError("add address "+p.String(), ifname, err)
	}
	return nil
}

// routeRow describes the on-link route to dst through the interface.
func routeRow(luid uint64, dst netip.Prefix) windows.MibIpForwardRow2 {
	dst = dst.Masked()
	var row windows.MibIpForwardRow2
	netioCall(procInitializeIpForwardEntry, uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = luid
	putSockaddrInet(&row.DestinationPrefix.Prefix, dst.Addr())
	row.DestinationPrefix.PrefixLength = uint8(dst.Bits())
	// an unspecified next hop of the same family: on-link
	unspec := netip.IPv4Unspecified()
	if dst.Addr().Is6() {
		unspec = netip.IPv6Unspecified()
	}
	putSockaddrInet(&row.NextHop, unspec)
	row.Metric = 0
	row.Protocol = windows.MIB_IPPROTO_NETMGMT
	return row
}

// AddRoute routes dst through the interface.
func AddRoute(ifname string, dst netip.Prefix) error {
	if err := validPrefix(dst); err != nil {
		return opError("add route", ifname, err)
	}
	luid, err := luidOf(ifname)
	if err == nil {
		row := routeRow(luid, dst)
		err = netioCall(procCreateIpForwardEntry2, uintptr(unsafe.Pointer(&row)))
		if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			err = nil
		}
	}
	if err != nil {
		return opError("add route "+dst.String(), ifname, err)
	}
	return nil
}

// DeleteRoute removes the route to dst through the interface. A route
// that does not exist is not an error.
func DeleteRoute(ifname string, dst netip.Prefix) error {
	if err := validPrefix(dst); err != nil {
		return opError("delete route", ifname, err)
	}
	luid, err := luidOf(ifname)
	if err == nil {
		row := routeRow(luid, dst)
		err = netioCall(procDeleteIpForwardEntry2, uintptr(unsafe.Pointer(&row)))
		if errors.Is(err, windows.ERROR_NOT_FOUND) {
			err = nil
		}
	}
	if err != nil {
		return opError("delete route "+dst.String(), ifname, err)
	}
	return nil
}

// DefaultInterface returns the interface of the default route (prefix
// length 0) for IPv4 or IPv6 with the lowest effective metric (route
// metric plus interface metric, as Windows chooses), skipping the
// interface named exclude and interfaces that are down.
func DefaultInterface(v6 bool, exclude string) (string, error) {
	fam := uint16(windows.AF_INET)
	if v6 {
		fam = windows.AF_INET6
	}
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(fam, &table); err != nil {
		return "", fmt.Errorf("ifconfig: listing routes: %w", err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	var routes []defaultRoute
	for _, r := range table.Rows() {
		if r.DestinationPrefix.PrefixLength != 0 || r.Loopback != 0 {
			continue
		}
		ifRow := windows.MibIpInterfaceRow{Family: fam, InterfaceLuid: r.InterfaceLuid}
		if err := windows.GetIpInterfaceEntry(&ifRow); err != nil {
			continue
		}
		routes = append(routes, defaultRoute{index: int(r.InterfaceIndex), metric: r.Metric + ifRow.Metric})
	}
	sortDefaultRoutes(routes)
	return pickDefault(routes, exclude, interfaceName)
}
