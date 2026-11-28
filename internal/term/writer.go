package term

import (
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// writer queues input for the PTY so a program that isn't reading never
// blocks a caller holding the terminal's lock.
type writer struct {
	mu     sync.Mutex
	cond   *sync.Cond
	queue  [][]byte
	size   int
	closed bool
	// onWrite is called for all input, even to a program that has exited
	// (a foreground check: process.go).
	onWrite func()
}

// maxQueued bounds input waiting for a program that has stopped reading.
const maxQueued = 4 << 20

func newWriter(f *os.File) *writer {
	w := &writer{}
	w.cond = sync.NewCond(&w.mu)
	go func() {
		for {
			w.mu.Lock()
			for len(w.queue) == 0 && !w.closed {
				w.cond.Wait()
			}
			if w.closed {
				w.mu.Unlock()
				return
			}
			data := w.queue[0]
			w.queue = w.queue[1:]
			w.size -= len(data)
			w.mu.Unlock()
			if _, err := f.Write(data); err != nil {
				return
			}
		}
	}()
	return w
}

func (w *writer) write(p []byte) {
	if len(p) == 0 {
		return
	}
	if w.onWrite != nil {
		w.onWrite()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.size+len(p) > maxQueued {
		return
	}
	w.queue = append(w.queue, append([]byte(nil), p...))
	w.size += len(p)
	w.cond.Signal()
}

func (w *writer) close() {
	w.mu.Lock()
	w.closed = true
	w.cond.Broadcast()
	w.mu.Unlock()
}

func tcgetpgrp(f *os.File) (int, error) {
	return unix.IoctlGetInt(int(f.Fd()), unix.TIOCGPGRP)
}
