package offload

import "errors"

// ErrTooManySegments is returned by Split when a superpacket has more
// segments than there are buffers; the segments that fit are returned.
var ErrTooManySegments = errors.New("too many segments")

// VirtioNetHdrLen is the length of the virtio_net_hdr that precedes every
// packet read from or written to a TUN device opened with IFF_VNET_HDR.
const VirtioNetHdrLen = virtioNetHdrLen

// Split turns what one read from such a device returned (in, starting with
// the virtio_net_hdr) into packets: a superpacket is segmented, and a
// checksum the kernel left to us is completed. Packet i is written to
// bufs[i][offset:], its length to sizes[i]; Split returns the number of
// packets.
func Split(in []byte, bufs [][]byte, sizes []int, offset int) (int, error) {
	return handleVirtioRead(in, bufs, sizes, offset)
}

// GRO coalesces packets for writing to such a device.
type GRO struct {
	tcp     *tcpGROTable
	udp     *udpGROTable
	canUDP  bool
	toWrite []int
}

// NewGRO returns a GRO; udp says whether the device accepts UDP
// superpackets (TUN_F_USO4/6, Linux 6.2 and later).
func NewGRO(udp bool) *GRO {
	return &GRO{tcp: newTCPGROTable(), udp: newUDPGROTable(), canUDP: udp, toWrite: make([]int, 0, IdealBatchSize)}
}

// Coalesce prepares packets bufs[i][offset:] for writing: segments of a
// flow are merged into the first of them, and every packet to write gets
// its virtio_net_hdr in the VirtioNetHdrLen bytes before offset, which
// must be free. It returns the indexes of the buffers to write, each from
// offset-VirtioNetHdrLen; the others were merged. The result is valid
// until the next call.
func (g *GRO) Coalesce(bufs [][]byte, offset int) ([]int, error) {
	g.toWrite = g.toWrite[:0]
	err := handleGRO(bufs, offset, g.tcp, g.udp, g.canUDP, &g.toWrite)
	g.tcp.reset()
	g.udp.reset()
	return g.toWrite, err
}
