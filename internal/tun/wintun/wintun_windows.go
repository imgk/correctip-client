//go:build windows && (amd64 || arm64)

package wintun

import (
	"errors"
	"fmt"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/imgk/correctip-client/internal/tun/memmod"
)

// The functions of wintun.h used here.
var procNames = []string{
	"WintunCreateAdapter",
	"WintunCloseAdapter",
	"WintunGetAdapterLUID",
	"WintunGetRunningDriverVersion",
	"WintunStartSession",
	"WintunEndSession",
	"WintunGetReadWaitEvent",
	"WintunReceivePacket",
	"WintunReleaseReceivePacket",
	"WintunAllocateSendPacket",
	"WintunSendPacket",
}

// procs maps a function name to its address in the loaded DLL.
var procs = sync.OnceValues(func() (map[string]uintptr, error) {
	m, err := memmod.LoadLibrary(dll)
	if err != nil {
		return nil, fmt.Errorf("wintun: loading the embedded wintun.dll: %w", err)
	}
	// The module is never freed: it stays loaded for the life of the
	// process.
	out := make(map[string]uintptr, len(procNames))
	for _, name := range procNames {
		p, err := m.ProcAddressByName(name)
		if err != nil {
			return nil, fmt.Errorf("wintun: %s: %w", name, err)
		}
		out[name] = p
	}
	return out, nil
})

// call calls a Wintun function. err is GetLastError, meaningful only if
// the function reports failure.
func call(name string, args ...uintptr) (uintptr, error) {
	ps, err := procs()
	if err != nil {
		return 0, err
	}
	r, _, errno := syscall.SyscallN(ps[name], args...)
	return r, errno
}

// Load loads the DLL; later calls return the first result.
func Load() error {
	_, err := procs()
	return err
}

// RunningDriverVersion returns the version of the loaded Wintun driver, or
// an error if none is loaded yet (before the first adapter is created).
func RunningDriverVersion() (uint32, error) {
	v, err := call("WintunGetRunningDriverVersion")
	if v == 0 {
		return 0, fmt.Errorf("wintun: driver version: %w", err)
	}
	return uint32(v), nil
}

// Adapter is a Wintun network adapter.
type Adapter struct{ h uintptr }

// CreateAdapter creates an adapter. guid, if not nil, makes Windows see
// the same network on every run instead of a new one.
func CreateAdapter(name, tunnelType string, guid *windows.GUID) (*Adapter, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	tt, err := windows.UTF16PtrFromString(tunnelType)
	if err != nil {
		return nil, err
	}
	h, err := call("WintunCreateAdapter", uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(tt)), uintptr(unsafe.Pointer(guid)))
	if h == 0 {
		return nil, fmt.Errorf("wintun: creating adapter %s: %w", name, err)
	}
	return &Adapter{h: h}, nil
}

// Close removes the adapter.
func (a *Adapter) Close() {
	call("WintunCloseAdapter", a.h)
}

// LUID returns the adapter's locally unique identifier.
func (a *Adapter) LUID() uint64 {
	var luid uint64
	call("WintunGetAdapterLUID", a.h, uintptr(unsafe.Pointer(&luid)))
	return luid
}

// Ring capacity bounds of wintun.h.
const (
	MinRingCapacity = 0x20000   // 128 KiB
	MaxRingCapacity = 0x4000000 // 64 MiB
)

// Session is a packet session on an adapter.
type Session struct{ h uintptr }

// StartSession starts a session with rings of the given capacity (a power
// of two between MinRingCapacity and MaxRingCapacity).
func (a *Adapter) StartSession(capacity uint32) (*Session, error) {
	h, err := call("WintunStartSession", a.h, uintptr(capacity))
	if h == 0 {
		return nil, fmt.Errorf("wintun: starting session: %w", err)
	}
	return &Session{h: h}, nil
}

// End ends the session.
func (s *Session) End() {
	call("WintunEndSession", s.h)
}

// ReadWaitEvent is signalled when packets are available to receive.
func (s *Session) ReadWaitEvent() windows.Handle {
	h, _ := call("WintunGetReadWaitEvent", s.h)
	return windows.Handle(h)
}

// Errors of ReceivePacket and AllocateSendPacket.
var (
	ErrNoMoreItems  = windows.ERROR_NO_MORE_ITEMS   // nothing to receive now
	ErrBufferFull   = windows.ERROR_BUFFER_OVERFLOW // send ring full
	ErrTerminating  = windows.ERROR_HANDLE_EOF      // adapter going away
	errInvalidRings = errors.New("wintun: corrupt ring")
)

// ReceivePacket returns the next packet. The slice points into the ring
// and is valid until ReleaseReceivePacket.
func (s *Session) ReceivePacket() ([]byte, error) {
	var size uint32
	p, err := call("WintunReceivePacket", s.h, uintptr(unsafe.Pointer(&size)))
	if p == 0 {
		if errors.Is(err, windows.ERROR_INVALID_DATA) {
			return nil, errInvalidRings
		}
		return nil, err
	}
	return unsafe.Slice(ringPtr(p), size), nil
}

// ReleaseReceivePacket gives a received packet back to the ring.
func (s *Session) ReleaseReceivePacket(p []byte) {
	call("WintunReleaseReceivePacket", s.h, uintptr(unsafe.Pointer(&p[0])))
}

// AllocateSendPacket reserves room for a packet of size bytes in the send
// ring; fill it and pass it to SendPacket.
func (s *Session) AllocateSendPacket(size int) ([]byte, error) {
	p, err := call("WintunAllocateSendPacket", s.h, uintptr(size))
	if p == 0 {
		return nil, err
	}
	return unsafe.Slice(ringPtr(p), size), nil
}

// SendPacket sends a packet from AllocateSendPacket.
func (s *Session) SendPacket(p []byte) {
	call("WintunSendPacket", s.h, uintptr(unsafe.Pointer(&p[0])))
}

// ringPtr turns an address in Wintun's ring memory, which Go does not
// manage, into a pointer.
func ringPtr(addr uintptr) *byte { return *(**byte)(unsafe.Pointer(&addr)) }
