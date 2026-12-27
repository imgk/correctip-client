//go:build linux

package tun

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

type linuxDevice struct {
	f    *os.File
	name string
}

// MultiQueue reports whether OpenQueues can open more than one queue.
const MultiQueue = true

// Open creates (or attaches to) the TUN interface name: TUN mode, no
// packet-info header. The file descriptor is non-blocking so the Go runtime
// poller can wait on it and Close interrupts pending reads.
func Open(name string) (Device, error) {
	return open(name, unix.IFF_TUN|unix.IFF_NO_PI)
}

// OpenQueues creates the TUN interface name with n queues
// (IFF_MULTI_QUEUE): one Device per queue, all for the same interface. The
// kernel spreads packets towards user space over the queues by flow, and
// sends a flow's packets to the queue its packets were last written on.
// The interface goes away when every queue is closed. n <= 1 is Open.
func OpenQueues(name string, n int) ([]Device, error) {
	return openN(name, n, unix.IFF_TUN|unix.IFF_NO_PI, func(d *linuxDevice) (Device, error) { return d, nil })
}

// openN opens n (at least 1) queues of name with flags, adding
// IFF_MULTI_QUEUE for more than one, and turns each into a Device with
// wrap. If one fails, those already opened are closed.
func openN(name string, n int, flags uint16, wrap func(*linuxDevice) (Device, error)) ([]Device, error) {
	n = max(n, 1)
	if n > 1 {
		flags |= unix.IFF_MULTI_QUEUE
	}
	devs := make([]Device, 0, n)
	for i := range n {
		d, err := open(name, flags)
		if err == nil {
			name = d.(*linuxDevice).name // the kernel may have filled in a %d pattern
			var w Device
			if w, err = wrap(d.(*linuxDevice)); err != nil {
				d.Close()
			} else {
				devs = append(devs, w)
			}
		}
		if err != nil {
			for _, d := range devs {
				d.Close()
			}
			return nil, fmt.Errorf("tun: queue %d of %s: %w", i, name, err)
		}
	}
	return devs, nil
}

func open(name string, flags uint16) (Device, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("tun: opening /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: interface name %q: %w", name, err)
	}
	ifr.SetUint16(flags)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: creating %s: %w", name, err)
	}
	return &linuxDevice{f: os.NewFile(uintptr(fd), "/dev/net/tun"), name: ifr.Name()}, nil
}

// wrapFile makes a device of an open TUN file (FromFD).
func wrapFile(f *os.File, name string) Device { return &linuxDevice{f: f, name: name} }

func (d *linuxDevice) Name() string                { return d.name }
func (d *linuxDevice) Read(b []byte) (int, error)  { return d.f.Read(b) }
func (d *linuxDevice) Write(b []byte) (int, error) { return d.f.Write(b) }
func (d *linuxDevice) Close() error                { return d.f.Close() }
