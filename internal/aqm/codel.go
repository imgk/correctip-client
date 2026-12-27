// Package aqm manages a packet queue by the time packets wait in it: CoDel
// (RFC 8289). A queue sized by length suits one link speed only: 700 KB is
// 2 ms at 2.5 Gbit/s and 115 ms at 50 Mbit/s. CoDel drops only when
// packets have waited longer than Target for at least Interval, more often
// the longer that lasts, so a fast link loses nothing and a slow one keeps
// a short queue: the connections in the tunnel see the drops and slow
// down, instead of filling a buffer they cannot see.
package aqm

import (
	"math"
	"time"
)

// The RFC's values for the Internet.
const (
	Target   = 5 * time.Millisecond
	Interval = 100 * time.Millisecond
)

// epoch is the origin of Now: monotonic time in nanoseconds.
var epoch = time.Now()

// Now returns the time for Enqueue stamps and Drop, in nanoseconds of the
// monotonic clock.
func Now() int64 { return int64(time.Since(epoch)) }

// CoDel decides, for each packet taken from a queue, whether to drop it.
// Its zero value is not ready: use New. It is not safe for concurrent use:
// the queue's consumer calls Drop, under the queue's lock if it has one.
type CoDel struct {
	target, interval int64

	firstAbove int64 // when the sojourn time will have been above target for an interval; 0: not above
	dropNext   int64 // when to drop next, while dropping
	count      uint32
	lastCount  uint32
	dropping   bool
}

// New returns a CoDel with the RFC's target and interval.
func New() *CoDel { return NewWith(Target, Interval) }

// NewWith returns a CoDel with the given target and interval.
func NewWith(target, interval time.Duration) *CoDel {
	return &CoDel{target: int64(target), interval: int64(interval)}
}

// Drop reports whether the packet just taken from the queue at now, which
// was put in at enqueued, is to be dropped. empty is whether what is left
// in the queue is at most one packet: a queue that drains is no standing
// queue, however long its last packet waited.
func (c *CoDel) Drop(now, enqueued int64, empty bool) bool {
	ok := c.okToDrop(now, now-enqueued, empty)
	if c.dropping {
		if !ok {
			c.dropping = false // the queue went below target
			return false
		}
		if now < c.dropNext {
			return false
		}
		c.count++
		c.dropNext = c.controlLaw(c.dropNext)
		return true
	}
	if !ok {
		return false
	}
	// enter dropping; if it was dropping recently, go on near the rate it
	// had reached (RFC 8289 section 5.6)
	c.dropping = true
	delta := c.count - c.lastCount
	c.count = 1
	if delta > 1 && now-c.dropNext < 16*c.interval {
		c.count = delta
	}
	c.dropNext = c.controlLaw(now)
	c.lastCount = c.count
	return true
}

// Dropping reports whether it is in its dropping state.
func (c *CoDel) Dropping() bool { return c.dropping }

func (c *CoDel) okToDrop(now, sojourn int64, empty bool) bool {
	if sojourn < c.target || empty {
		c.firstAbove = 0
		return false
	}
	if c.firstAbove == 0 {
		c.firstAbove = now + c.interval
		return false
	}
	return now >= c.firstAbove
}

// controlLaw is when to drop next: sooner, the more were dropped.
func (c *CoDel) controlLaw(t int64) int64 {
	return t + int64(float64(c.interval)/math.Sqrt(float64(c.count)))
}
