// Package tun opens TUN devices: /dev/net/tun on Linux and utun on macOS
// without third-party libraries, and Wintun on Windows (amd64, arm64; see
// internal/tun/wintun). Read and Write move exactly one raw IP packet per
// call. On Linux a device can also have several queues (OpenQueues) and
// segmentation offload (OpenOffload, BatchDevice); OpenDevice picks the
// best a platform offers.
package tun

import (
	"errors"
	"runtime"
)

// DefaultMTU is the MTU of a TUN device unless configured: the IPv6
// minimum.
const DefaultMTU = 1280

// DefaultQueues is the number of queues a device gets unless configured:
// the number of CPUs Go uses, at most 4, where devices can have several
// queues (MultiQueue), else 1.
func DefaultQueues() int {
	if !MultiQueue {
		return 1
	}
	return min(runtime.GOMAXPROCS(0), 4)
}

// Device is an open TUN device.
type Device interface {
	// Name returns the interface name, e.g. "cip0" or "utun5".
	Name() string
	// Read reads one IP packet.
	Read(b []byte) (int, error)
	// Write writes one IP packet.
	Write(b []byte) (int, error)
	// Close closes the device; the kernel removes the interface together
	// with its addresses and routes.
	Close() error
}

// ErrMalformed wraps an error about a packet ReadBatch could not split;
// the device itself is fine.
var ErrMalformed = errors.New("tun: malformed packet")

// ErrUnsupported is returned on platforms without TUN support.
var ErrUnsupported = errors.New("tun: TUN devices are only supported on Linux, macOS and Windows (amd64, arm64)")

// BatchDevice is a Device that moves many packets per call.
type BatchDevice interface {
	Device
	// ReadBatch reads what one read returns, a packet or a superpacket,
	// into bufs[i][offset:] (packet i, its length in sizes[i]) and returns
	// the number of packets. Segments that do not fit in bufs are dropped.
	ReadBatch(bufs [][]byte, sizes []int, offset int) (int, error)
	// WriteBatch writes the packets bufs[i][offset:], coalescing segments
	// of a flow. It needs offload.VirtioNetHdrLen free bytes before offset
	// in every buffer and modifies the buffers.
	WriteBatch(bufs [][]byte, offset int) (int, error)
}

// Group is a device with several queues: the first queue stands for the
// device (its name, single-packet use), Queues returns them all, and Close
// closes them all, which removes the interface.
type Group struct {
	Device // the first queue
	qs     []Device
}

// Queues returns the queues.
func (g *Group) Queues() []Device { return g.qs }

// Close closes every queue.
func (g *Group) Close() error {
	var err error
	for _, q := range g.qs {
		err = errors.Join(err, q.Close())
	}
	return err
}

// Queues returns a device's queues: those of a Group (or anything else
// with Queues), else the device itself.
func Queues(dev Device) []Device {
	if g, ok := dev.(interface{ Queues() []Device }); ok && len(g.Queues()) > 0 {
		return g.Queues()
	}
	return []Device{dev}
}

// Info tells how OpenDevice opened a device.
type Info struct {
	Queues     int
	Offload    bool
	OffloadErr error // why offload is off where the platform has it
}

// OpenDevice opens the TUN device name with n queues (at least 1; one on
// platforms without MultiQueue), with segmentation offload where the
// platform has it; if the kernel refuses offload it opens without and
// says why in Info.OffloadErr. With several queues the device is a *Group.
func OpenDevice(name string, n int) (Device, Info, error) {
	var info Info
	qs, err := OpenOffload(name, n)
	if err == nil {
		info.Offload = Offload
	} else if Offload {
		info.OffloadErr = err
		qs, err = OpenQueues(name, n)
	}
	if err != nil {
		return nil, info, err
	}
	info.Queues = len(qs)
	if len(qs) == 1 {
		return qs[0], info, nil
	}
	return &Group{Device: qs[0], qs: qs}, info, nil
}

// PacketReader is the reading side of a device or queue.
type PacketReader interface {
	Read(b []byte) (int, error)
}

// ReadPackets reads r until it fails, handing every packet to deliver: one
// at a time, or a whole split superpacket per read if r is a BatchDevice.
// mtu sizes the batch buffers (0: 16 KiB); a superpacket that cannot be
// split is reported to malformed and skipped. The packet passed to deliver
// is only valid during the call.
func ReadPackets(r PacketReader, mtu int, deliver func(pkt []byte), malformed func()) error {
	br, ok := r.(interface {
		ReadBatch(bufs [][]byte, sizes []int, offset int) (int, error)
	})
	if !ok {
		b := make([]byte, 65535)
		for {
			n, err := r.Read(b)
			if err != nil {
				return err
			}
			deliver(b[:n])
		}
	}
	// A packet that is not a superpacket always lands in bufs[0]; split
	// segments are at most the MTU.
	size := mtu
	if size <= 0 {
		size = 16 << 10
	}
	bufs := make([][]byte, batchSize)
	bufs[0] = make([]byte, 65535)
	for i := 1; i < len(bufs); i++ {
		bufs[i] = make([]byte, max(size, 1500))
	}
	sizes := make([]int, len(bufs))
	for {
		n, err := br.ReadBatch(bufs, sizes, 0)
		if errors.Is(err, ErrMalformed) {
			malformed()
			continue
		}
		if err != nil {
			return err
		}
		for i := range n {
			deliver(bufs[i][:sizes[i]])
		}
	}
}
