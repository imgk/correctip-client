//go:build darwin

package tun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	utunControlName = "com.apple.net.utun_control"
	sysprotoControl = 2 // SYSPROTO_CONTROL
	utunOptIfname   = 2 // UTUN_OPT_IFNAME
	// afHeaderLen is the protocol family header utun puts before every
	// packet.
	afHeaderLen = 4
)

type darwinDevice struct {
	f    *os.File
	name string

	rmu  sync.Mutex
	rbuf []byte
	wbuf sync.Pool
}

// Open creates a utun interface. name is "utun" for the next free unit
// or "utunN" for a specific one; Name returns the actual name.
func Open(name string) (Device, error) {
	unit, err := utunUnit(name)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return nil, fmt.Errorf("tun: opening control socket: %w", err)
	}
	unix.CloseOnExec(fd)
	info := &unix.CtlInfo{}
	copy(info.Name[:], utunControlName)
	if err := unix.IoctlCtlInfo(fd, info); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: looking up utun control: %w", err)
	}
	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id, Unit: unit}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: creating %s: %w", name, err)
	}
	ifname, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: reading interface name: %w", err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: %w", err)
	}
	return newDarwinDevice(os.NewFile(uintptr(fd), ifname), ifname), nil
}

// wrapFile makes a device of an open utun socket (FromFD).
func wrapFile(f *os.File, name string) Device { return newDarwinDevice(f, name) }

func newDarwinDevice(f *os.File, name string) *darwinDevice {
	return &darwinDevice{
		f:    f,
		name: name,
		rbuf: make([]byte, afHeaderLen+65535),
		wbuf: sync.Pool{New: func() any { b := make([]byte, afHeaderLen+65535); return &b }},
	}
}

// utunUnit maps "utun" to 0 (kernel picks) and "utunN" to N+1.
func utunUnit(name string) (uint32, error) {
	rest, ok := strings.CutPrefix(name, "utun")
	if !ok {
		return 0, fmt.Errorf("tun: %q: name must be utun or utunN", name)
	}
	if rest == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(rest, 10, 31)
	if err != nil || (len(rest) > 1 && rest[0] == '0') {
		return 0, fmt.Errorf("tun: %q: name must be utun or utunN", name)
	}
	return uint32(n) + 1, nil
}

func (d *darwinDevice) Name() string { return d.name }

// Read reads one packet and strips the protocol family header.
func (d *darwinDevice) Read(b []byte) (int, error) {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	n, err := d.f.Read(d.rbuf)
	if err != nil {
		return 0, err
	}
	if n < afHeaderLen {
		return 0, errors.New("tun: short read")
	}
	return copy(b, d.rbuf[afHeaderLen:n]), nil
}

// Write prepends the protocol family header and writes one packet.
func (d *darwinDevice) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if len(b) > 65535 {
		return 0, errors.New("tun: packet too large")
	}
	var family uint32
	switch b[0] >> 4 {
	case 4:
		family = unix.AF_INET
	case 6:
		family = unix.AF_INET6
	default:
		return 0, errors.New("tun: not an IPv4 or IPv6 packet")
	}
	bp := d.wbuf.Get().(*[]byte)
	defer d.wbuf.Put(bp)
	buf := (*bp)[:afHeaderLen+len(b)]
	binary.BigEndian.PutUint32(buf, family)
	copy(buf[afHeaderLen:], b)
	n, err := d.f.Write(buf)
	if err != nil {
		return 0, err
	}
	return max(n-afHeaderLen, 0), nil
}

func (d *darwinDevice) Close() error { return d.f.Close() }
