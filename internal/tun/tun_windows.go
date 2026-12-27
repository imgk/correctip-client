//go:build windows && (amd64 || arm64)

package tun

import (
	"crypto/sha256"
	"errors"
	"net"
	"sync"

	"golang.org/x/sys/windows"

	"github.com/imgk/correctip-client/internal/tun/wintun"
)

// ringCapacity is the size of each Wintun ring (receive and send).
const ringCapacity = 0x800000 // 8 MiB

type windowsDevice struct {
	name    string
	adapter *wintun.Adapter
	session *wintun.Session
	waitOn  [2]windows.Handle // Wintun's read event, then our close event
	closeEv windows.Handle    // ours: Close was called

	// Ring operations hold mu for reading; Close takes it for writing
	// before ending the session, so no operation uses a freed ring.
	mu     sync.RWMutex
	closed bool
	once   sync.Once
}

// Open creates a Wintun adapter called name and starts a session on it.
// The adapter's GUID is derived from the name, so that Windows recognises
// the same network on every run. Closing the device removes the adapter
// with its addresses and routes. Needs Administrator rights.
func Open(name string) (Device, error) {
	sum := sha256.Sum256([]byte("correctip wintun adapter " + name))
	guid := windows.GUID{
		Data1: uint32(sum[0])<<24 | uint32(sum[1])<<16 | uint32(sum[2])<<8 | uint32(sum[3]),
		Data2: uint16(sum[4])<<8 | uint16(sum[5]),
		Data3: uint16(sum[6])<<8 | uint16(sum[7]),
	}
	copy(guid.Data4[:], sum[8:16])
	adapter, err := wintun.CreateAdapter(name, "correctip", &guid)
	if err != nil {
		return nil, err
	}
	session, err := adapter.StartSession(ringCapacity)
	if err != nil {
		adapter.Close()
		return nil, err
	}
	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		session.End()
		adapter.Close()
		return nil, err
	}
	return &windowsDevice{name: name, adapter: adapter, session: session, waitOn: [2]windows.Handle{session.ReadWaitEvent(), closeEv}, closeEv: closeEv}, nil
}

func (d *windowsDevice) Name() string { return d.name }

func (d *windowsDevice) Read(b []byte) (int, error) {
	for {
		n, again, err := d.tryRead(b)
		if !again {
			return n, err
		}
		ev, err := windows.WaitForMultipleObjects(d.waitOn[:], false, windows.INFINITE)
		if err != nil {
			return 0, err
		}
		if ev == windows.WAIT_OBJECT_0+1 {
			return 0, net.ErrClosed
		}
	}
}

// tryRead receives one packet if there is one; again means wait first.
func (d *windowsDevice) tryRead(b []byte) (n int, again bool, err error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return 0, false, net.ErrClosed
	}
	p, err := d.session.ReceivePacket()
	switch {
	case errors.Is(err, wintun.ErrNoMoreItems):
		return 0, true, nil
	case errors.Is(err, wintun.ErrTerminating):
		return 0, false, net.ErrClosed
	case err != nil:
		return 0, false, err
	}
	n = copy(b, p)
	d.session.ReleaseReceivePacket(p)
	return n, false, nil
}

// Write sends one packet. A full send ring drops it, as a full device
// queue would.
func (d *windowsDevice) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return 0, net.ErrClosed
	}
	p, err := d.session.AllocateSendPacket(len(b))
	switch {
	case errors.Is(err, wintun.ErrBufferFull):
		return len(b), nil
	case errors.Is(err, wintun.ErrTerminating):
		return 0, net.ErrClosed
	case err != nil:
		return 0, err
	}
	copy(p, b)
	d.session.SendPacket(p)
	return len(b), nil
}

func (d *windowsDevice) Close() error {
	d.once.Do(func() {
		windows.SetEvent(d.closeEv) // wakes a waiting Read
		d.mu.Lock()
		d.closed = true
		d.session.End()
		d.adapter.Close()
		d.mu.Unlock()
		// closeEv stays open: a Read about to wait on it must not get a
		// closed (or reused) handle. One event per device is negligible.
	})
	return nil
}
