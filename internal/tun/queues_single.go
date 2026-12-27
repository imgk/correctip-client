//go:build !linux

package tun

// MultiQueue reports whether OpenQueues can open more than one queue.
const MultiQueue = false

// OpenQueues opens a single queue: this platform's TUN devices have one.
// Callers asking for more should say so (see MultiQueue).
func OpenQueues(name string, n int) ([]Device, error) {
	d, err := Open(name)
	if err != nil {
		return nil, err
	}
	return []Device{d}, nil
}

// Offload reports whether OpenOffload enables segmentation offload.
const Offload = false

// OpenOffload is OpenQueues: segmentation offload needs Linux.
func OpenOffload(name string, n int) ([]Device, error) { return OpenQueues(name, n) }
