package tun

import (
	"sync"

	"github.com/imgk/correctip-client/internal/tun/offload"
)

const (
	// batchWriterQueueLen bounds the packets waiting for a BatchWriter;
	// beyond it packets are dropped, like a congested TUN.
	batchWriterQueueLen = 1024
	// batchBufSize is the room of each of the writer's batch buffers:
	// segments of a flow are coalesced into one buffer, up to this size.
	batchBufSize = 16 << 10
	// batchSize is the number of packets read or written per call.
	batchSize = offload.IdealBatchSize
	// PacketBufSize is the size of the pooled packet buffers: enough for
	// MTUs up to 2048 bytes. Larger packets get their own buffer.
	PacketBufSize = 2048
)

var packetPool = sync.Pool{New: func() any {
	b := make([]byte, PacketBufSize)
	return &b
}}

// GetPacketBuf returns a buffer of length n, from a pool if n fits; return
// it with PutPacketBuf. Pointers keep returning it allocation-free.
func GetPacketBuf(n int) *[]byte {
	if n > PacketBufSize {
		b := make([]byte, n)
		return &b
	}
	bp := packetPool.Get().(*[]byte)
	*bp = (*bp)[:n]
	return bp
}

// PutPacketBuf returns a buffer from GetPacketBuf to the pool.
func PutPacketBuf(bp *[]byte) {
	if cap(*bp) == PacketBufSize {
		packetPool.Put(bp)
	}
}

// BatchWriteDevice is the part of a BatchDevice a BatchWriter uses.
type BatchWriteDevice interface {
	WriteBatch(bufs [][]byte, offset int) (int, error)
}

// BatchWriter writes packets to a BatchDevice from its own goroutine,
// sending whatever has accumulated (up to batchSize packets)
// in one WriteBatch, so that the device coalesces segments of a flow.
type BatchWriter struct {
	dev  BatchWriteDevice
	out  chan *[]byte
	done chan struct{}
	drop func() // called for a dropped packet or a failed batch
}

// NewBatchWriter starts a writer for dev; drop (if not nil) is called for
// every packet dropped because the writer is behind, and for every batch
// that fails.
func NewBatchWriter(dev BatchWriteDevice, drop func()) *BatchWriter {
	if drop == nil {
		drop = func() {}
	}
	w := &BatchWriter{dev: dev, out: make(chan *[]byte, batchWriterQueueLen), done: make(chan struct{}), drop: drop}
	go w.run()
	return w
}

// Write queues a copy of pkt. It never blocks.
func (w *BatchWriter) Write(pkt []byte) {
	bp := GetPacketBuf(len(pkt))
	copy(*bp, pkt)
	select {
	case w.out <- bp:
	default:
		PutPacketBuf(bp)
		w.drop()
	}
}

func (w *BatchWriter) run() {
	defer close(w.done)
	hdr := offload.VirtioNetHdrLen
	arena := make([][]byte, batchSize)
	for i := range arena {
		arena[i] = make([]byte, hdr+batchBufSize)
	}
	held := make([]*[]byte, 0, batchSize)
	bufs := make([][]byte, 0, batchSize)
	for bp := range w.out {
		held = append(held[:0], bp)
	drain:
		for len(held) < batchSize {
			select {
			case bp, ok := <-w.out:
				if !ok {
					break drain
				}
				held = append(held, bp)
			default:
				break drain
			}
		}
		bufs = bufs[:0]
		for i, h := range held {
			pkt := *h
			b := arena[i]
			if len(pkt) > batchBufSize {
				b = make([]byte, hdr+len(pkt)) // rare: larger than the batch buffers
			}
			b = b[:hdr+len(pkt)]
			copy(b[hdr:], pkt)
			bufs = append(bufs, b)
			PutPacketBuf(h)
		}
		if _, err := w.dev.WriteBatch(bufs, hdr); err != nil {
			w.drop()
		}
	}
}

// Close stops the writer once nothing calls Write any more; queued
// packets are written first.
func (w *BatchWriter) Close() {
	close(w.out)
	<-w.done
}
