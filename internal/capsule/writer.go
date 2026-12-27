package capsule

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/imgk/correctip-client/internal/aqm"
)

const (
	// maxQueued bounds the bytes a Writer queues: beyond it datagrams are
	// dropped, as a full router drops, and control capsules wait. CoDel
	// keeps the queue far shorter; this only bounds a burst.
	maxQueued = 1 << 20
	// queuedEmpty is what counts as an empty queue for CoDel: at most one
	// packet left.
	queuedEmpty = 2048
	// keepBuf is the most queue buffer kept once the queue empties: a
	// larger one came from a rare burst (the old Writer kept 2 x 256 KiB).
	keepBuf = 256 << 10
)

// How much one write carries. Every byte handed to the stream waits there
// unseen by CoDel, so on a slow link a batch must be small next to what
// the link sends in CoDel's target (5 ms at 50 Mbit/s is 31 KB); on a
// fast one, small batches cost a syscall and a TLS record each (32 KiB:
// 30% less throughput at 2.5 Gbit/s than 256 KiB; LQ). So the batch
// follows the stream's rate: batchTime of it, between the bounds. A write
// the stream makes wait shows its rate; a full batch written at once
// doubles it.
const (
	minBatch  = 16 << 10
	maxBatch  = 256 << 10
	batchTime = 2 * time.Millisecond
	// blockedWrite: a write taking longer waited for the stream
	blockedWrite = time.Millisecond
)

// entry is a capsule in the queue: its size and when it was queued. A
// datagram may be dropped; a control capsule (ctrl) never is.
type entry struct {
	n    int32
	ctrl bool
	// cover: a packet an extension sends for the peer to drop (cover
	// traffic), dropped as a datagram but not counted
	cover bool
	at    int64 // aqm.Now()
}

// Writer combines capsules into few writes, and keeps the queue in front
// of the stream short. Callers queue a capsule and return: they never wait
// for the stream, except a control capsule when the queue is full. A
// flusher goroutine takes what has accumulated, up to a batch, and writes
// it in one Write (and one flush), so under load many capsules share a TLS
// record and a syscall, while an idle stream sends a capsule at once.
// Taking them, it drops datagrams that waited too long (CoDel): the
// tunnel's queue is then not a buffer the connections in the tunnel cannot
// see. Capsules are written in the order they were queued.
//
// The queue is buf[off:], capsules framed, and ents[eoff:], their entries.
// Callers only append to them; the flusher alone moves off and eoff and
// compacts, so the bytes it writes outside the lock stay where they are.
type Writer struct {
	w     io.Writer
	flush func() error // after each write; nil if not needed
	abort io.Closer    // makes a blocked write return; called by Close

	closeOnce sync.Once
	closeErr  error

	mu     sync.Mutex
	space  *sync.Cond // the queue shrank, an error happened or Close was called
	buf    []byte
	off    int
	ents   []entry
	eoff   int
	codel  *aqm.CoDel
	err    error // sticky write error
	closed bool

	dropped atomic.Uint64          // datagrams dropped: the queue full, or CoDel
	onDrop  atomic.Pointer[func()] // also called for each (OnDrop)

	// the flusher's
	segs  []seg  // kept runs of buf in this batch
	out   []byte // the batch, when something was dropped
	batch int    // bytes to take a write, minBatch..maxBatch

	kick chan struct{} // wakes the flusher; capacity 1
	done chan struct{} // closed when the flusher returns
}

// seg is a run of buf to write.
type seg struct{ from, to int }

// NewWriter returns a Writer writing to w and calling flush (if not nil)
// after each write. It starts the flusher goroutine; Close stops it,
// first closing abort, which must make a write blocked on w return
// (closing the connection, or setting a past write deadline).
func NewWriter(w io.Writer, flush func() error, abort io.Closer) *Writer {
	cw := &Writer{w: w, flush: flush, abort: abort, codel: aqm.New(), batch: minBatch, kick: make(chan struct{}, 1), done: make(chan struct{})}
	cw.space = sync.NewCond(&cw.mu)
	go cw.run()
	return cw
}

// Write queues a whole capsule, waiting while the queue is full.
func (cw *Writer) Write(capsule []byte) error {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	for cw.err == nil && !cw.closed && len(cw.buf)-cw.off >= maxQueued {
		cw.space.Wait()
	}
	if err := cw.stoppedLocked(); err != nil {
		return err
	}
	cw.buf = append(cw.buf, capsule...)
	cw.pushLocked(len(capsule), true)
	return nil
}

// WriteDatagram queues a DATAGRAM capsule carrying an IP packet. When the
// queue is full the packet is dropped (and counted), not waited for.
func (cw *Writer) WriteDatagram(packet []byte) error {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	if err := cw.stoppedLocked(); err != nil {
		return err
	}
	if len(cw.buf)-cw.off >= maxQueued {
		cw.drop()
		return nil
	}
	n := len(cw.buf)
	cw.buf = AppendDatagram(cw.buf, packet)
	cw.pushLocked(len(cw.buf)-n, false)
	return nil
}

// WriteDatagramPayload queues a DATAGRAM capsule with payload, its
// context ID first (an extension's packets, such as compressed ones), as
// WriteDatagram does.
func (cw *Writer) WriteDatagramPayload(payload []byte) error {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	if err := cw.stoppedLocked(); err != nil {
		return err
	}
	if len(cw.buf)-cw.off >= maxQueued {
		cw.drop()
		return nil
	}
	n := len(cw.buf)
	cw.buf = AppendDatagramPayload(cw.buf, payload)
	cw.pushLocked(len(cw.buf)-n, false)
	return nil
}

// errPeerNotReading: the queue grew past maxControlQueued with control
// capsules the peer's own capsules called for.
var errPeerNotReading = errors.New("capsule: the peer does not read: its control capsules' answers fill the queue")

// maxControlQueued bounds the queue for WriteControl.
const maxControlQueued = 4 * maxQueued

// WriteControl queues a whole control capsule without waiting: the
// session's reader answers the peer with it (an extension's
// acknowledgements), and a reader
// waiting for the queue to drain could deadlock with a peer doing the
// same. A queue already maxControlQueued long is an error instead (the
// peer sends but does not read): the session ends.
func (cw *Writer) WriteControl(capsule []byte) error {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	if err := cw.stoppedLocked(); err != nil {
		return err
	}
	if len(cw.buf)-cw.off >= maxControlQueued {
		return errPeerNotReading
	}
	cw.buf = append(cw.buf, capsule...)
	cw.pushLocked(len(capsule), true)
	return nil
}

// Dropped returns how many datagrams were dropped so far.
func (cw *Writer) Dropped() uint64 { return cw.dropped.Load() }

// OnDrop sets f to be called for each datagram dropped from now on. f
// must be quick: it runs under the Writer's lock.
func (cw *Writer) OnDrop(f func()) { cw.onDrop.Store(&f) }

func (cw *Writer) drop() {
	cw.dropped.Add(1)
	if f := cw.onDrop.Load(); f != nil {
		(*f)()
	}
}

func (cw *Writer) stoppedLocked() error {
	if cw.closed {
		return net.ErrClosed
	}
	return cw.err
}

func (cw *Writer) pushLocked(n int, ctrl bool) {
	cw.ents = append(cw.ents, entry{n: int32(n), ctrl: ctrl, at: aqm.Now()})
	select {
	case cw.kick <- struct{}{}:
	default:
	}
}

// takeLocked takes capsules from the queue, up to cw.batch bytes, into
// cw.segs, dropping the datagrams CoDel tells it to. It first compacts
// the queue: the flusher wrote the last batch, so nothing refers to it.
func (cw *Writer) takeLocked() {
	switch {
	case cw.off == len(cw.buf):
		if cap(cw.buf) > keepBuf {
			cw.buf, cw.ents = nil, nil
		}
		cw.buf, cw.off, cw.ents, cw.eoff = cw.buf[:0], 0, cw.ents[:0], 0
	case cw.off > cap(cw.buf)/2:
		cw.buf = cw.buf[:copy(cw.buf, cw.buf[cw.off:])]
		cw.ents = cw.ents[:copy(cw.ents, cw.ents[cw.eoff:])]
		cw.off, cw.eoff = 0, 0
	}
	now, n := aqm.Now(), 0
	for cw.eoff < len(cw.ents) && n < cw.batch {
		e := cw.ents[cw.eoff]
		cw.eoff++
		from := cw.off
		cw.off += int(e.n)
		if !e.ctrl && cw.codel.Drop(now, e.at, len(cw.buf)-cw.off <= queuedEmpty) {
			if !e.cover {
				cw.drop()
			}
			continue
		}
		if k := len(cw.segs); k > 0 && cw.segs[k-1].to == from {
			cw.segs[k-1].to = cw.off
		} else {
			cw.segs = append(cw.segs, seg{from, cw.off})
		}
		n += int(e.n)
	}
}

// run is the flusher: it writes what is queued until Close or a write
// error, which is then returned by later calls.
func (cw *Writer) run() {
	defer close(cw.done)
	for range cw.kick {
		for {
			cw.mu.Lock()
			if cw.closed || cw.err != nil {
				cw.mu.Unlock()
				return
			}
			if cw.eoff == len(cw.ents) {
				cw.mu.Unlock()
				break
			}
			cw.segs = cw.segs[:0]
			cw.takeLocked()
			buf := cw.buf // callers only append beyond what was taken
			cw.space.Broadcast()
			cw.mu.Unlock()

			var out []byte
			switch len(cw.segs) {
			case 0:
				continue // all dropped
			case 1:
				out = buf[cw.segs[0].from:cw.segs[0].to]
			default:
				out = cw.out[:0]
				for _, s := range cw.segs {
					out = append(out, buf[s.from:s.to]...)
				}
				cw.out = out
			}
			start := time.Now()
			_, err := cw.w.Write(out)
			if err == nil && cw.flush != nil {
				err = cw.flush()
			}
			cw.adapt(len(out), time.Since(start))
			if err != nil {
				cw.mu.Lock()
				if cw.err == nil {
					cw.err = err
				}
				cw.space.Broadcast()
				cw.mu.Unlock()
				return
			}
		}
	}
}

// adapt sets the batch size after a write of n bytes that took d.
func (cw *Writer) adapt(n int, d time.Duration) {
	switch {
	case d >= blockedWrite:
		want := int(float64(n) / d.Seconds() * batchTime.Seconds())
		cw.batch = min(max(want, minBatch), maxBatch)
	case n >= cw.batch:
		cw.batch = min(2*cw.batch, maxBatch)
	}
}

// Close stops the Writer: capsules not written yet are dropped and later
// writes fail. It closes abort, so that a blocked write returns, waits for
// the flusher and returns abort's error. Later calls return the same.
func (cw *Writer) Close() error {
	cw.closeOnce.Do(func() {
		cw.mu.Lock()
		cw.closed = true
		close(cw.kick)
		cw.space.Broadcast()
		cw.mu.Unlock()
		cw.closeErr = cw.abort.Close()
		<-cw.done
	})
	return cw.closeErr
}
