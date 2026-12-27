//go:build linux

package tun

import (
	"errors"
	"fmt"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/imgk/correctip-client/internal/tun/offload"
)

// TUN offloads: checksum and TCP segmentation (Linux 2.6), UDP
// segmentation (Linux 6.2).
const (
	tunTCPOffloads = unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6
	tunUDPOffloads = unix.TUN_F_USO4 | unix.TUN_F_USO6
)

// Offload reports whether OpenOffload enables segmentation offload.
const Offload = true

// OpenOffload is OpenQueues with segmentation offload: the devices also
// implement BatchDevice. The kernel hands over up to 64 KiB of a TCP (or
// UDP, on Linux 6.2 and later) flow per read, which ReadBatch splits into
// packets, and WriteBatch coalesces packets into such superpackets. Plain
// Read and Write still move one packet.
func OpenOffload(name string, n int) ([]Device, error) {
	return openN(name, n, unix.IFF_TUN|unix.IFF_NO_PI|unix.IFF_VNET_HDR, func(d *linuxDevice) (Device, error) {
		fd := int(d.f.Fd())
		if err := unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, tunTCPOffloads); err != nil {
			return nil, fmt.Errorf("enabling offloads: %w", err)
		}
		udp := unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, tunTCPOffloads|tunUDPOffloads) == nil
		return &offloadDevice{linuxDevice: d, gro: offload.NewGRO(udp)}, nil
	})
}

// offloadDevice is a TUN queue opened with IFF_VNET_HDR: every read and
// write carries a virtio_net_hdr.
type offloadDevice struct {
	*linuxDevice

	rmu  sync.Mutex
	rbuf [offload.VirtioNetHdrLen + 65535]byte
	// plain Read: segments of the last superpacket not returned yet
	one     [][]byte
	oneSize []int
	oneNext int
	oneN    int

	wmu  sync.Mutex
	gro  *offload.GRO
	wbuf [offload.VirtioNetHdrLen + 65535]byte
}

var _ BatchDevice = (*offloadDevice)(nil)

func (d *offloadDevice) ReadBatch(bufs [][]byte, sizes []int, offset int) (int, error) {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	return d.readBatchLocked(bufs, sizes, offset)
}

func (d *offloadDevice) readBatchLocked(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := d.f.Read(d.rbuf[:])
	if err != nil {
		return 0, err
	}
	k, err := offload.Split(d.rbuf[:n], bufs, sizes, offset)
	switch {
	case err == nil:
		return k, nil
	case errors.Is(err, offload.ErrTooManySegments):
		return k, nil // the rest is lost, as with a full queue
	}
	return 0, fmt.Errorf("%w: %w", ErrMalformed, err)
}

// Read returns one packet, splitting superpackets as needed.
func (d *offloadDevice) Read(b []byte) (int, error) {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	for d.oneNext >= d.oneN {
		if d.one == nil {
			d.one = make([][]byte, offload.IdealBatchSize)
			d.one[0] = make([]byte, 65535) // a packet that is not split
			for i := 1; i < len(d.one); i++ {
				d.one[i] = make([]byte, 16<<10) // segments: at most the MTU
			}
			d.oneSize = make([]int, offload.IdealBatchSize)
		}
		n, err := d.readBatchLocked(d.one, d.oneSize, 0)
		if err != nil {
			return 0, err
		}
		d.oneN, d.oneNext = n, 0
	}
	i := d.oneNext
	d.oneNext++
	return copy(b, d.one[i][:d.oneSize[i]]), nil
}

func (d *offloadDevice) WriteBatch(bufs [][]byte, offset int) (int, error) {
	if offset < offload.VirtioNetHdrLen {
		return 0, fmt.Errorf("tun: WriteBatch needs %d bytes before offset", offload.VirtioNetHdrLen)
	}
	d.wmu.Lock()
	defer d.wmu.Unlock()
	toWrite, err := d.gro.Coalesce(bufs, offset)
	if err != nil {
		return 0, err
	}
	written := 0
	var errs error
	for _, i := range toWrite {
		if _, err := d.f.Write(bufs[i][offset-offload.VirtioNetHdrLen:]); err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		written++
	}
	return written, errs
}

// Write writes one packet behind an empty virtio_net_hdr (no offload).
func (d *offloadDevice) Write(b []byte) (int, error) {
	if len(b) > 65535 {
		return 0, errors.New("tun: packet too large")
	}
	d.wmu.Lock()
	defer d.wmu.Unlock()
	clear(d.wbuf[:offload.VirtioNetHdrLen])
	n := copy(d.wbuf[offload.VirtioNetHdrLen:], b)
	if _, err := d.f.Write(d.wbuf[:offload.VirtioNetHdrLen+n]); err != nil {
		return 0, err
	}
	return n, nil
}
