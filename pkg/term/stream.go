package term

import (
	"crypto/rand"
	"encoding/binary"
	"sync"
)

// ReplayBytes is how much of a stream is kept for resuming.
const ReplayBytes = 8 << 20

// Stream is one data connection's view of a terminal: the bytes since it
// opened (a snapshot, a resize marker, then output), kept so a dropped
// connection can resume from any offset still held.
type Stream struct {
	Nonce  uint64
	mu     sync.Mutex
	buf    []byte
	base   uint64 // the offset of buf[0]
	notify chan struct{}
	done   chan struct{}
	ended  bool
	gone   bool // the block closed
	t      *Terminal
}

// OpenStream starts a stream at the terminal's current state.
func (t *Terminal) OpenStream() (*Stream, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, ErrClosed
	}
	snap, err := t.vt.Snapshot()
	if err != nil {
		return nil, err
	}
	var n [8]byte
	for binary.LittleEndian.Uint64(n[:]) == 0 {
		rand.Read(n[:])
	}
	s := &Stream{Nonce: binary.LittleEndian.Uint64(n[:]), notify: make(chan struct{}, 1), done: make(chan struct{}), t: t}
	s.buf = append(snap, t.resizeMarker(s.Nonce)...)
	if t.theme != nil {
		s.buf = append(s.buf, t.themeMarker(s.Nonce)...)
	}
	if t.exit != nil {
		s.buf = append(s.buf, marker(s.Nonce, map[string]any{"type": "child_exited", "exit_code": *t.exit})...)
	}
	t.streams[s] = true
	return s, nil
}

func (s *Stream) append(p []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return
	}
	s.buf = append(s.buf, p...)
	// Kept to ReplayBytes, trimmed once it's twice that: trimming on
	// every append copied the whole buffer each time (image output fills
	// it fast). In place, so the array is reused.
	if len(s.buf) > 2*ReplayBytes {
		over := len(s.buf) - ReplayBytes
		s.buf = s.buf[:copy(s.buf, s.buf[over:])]
		s.base += uint64(over)
	}
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

// Read returns up to max bytes from an offset, or none if there are none yet.
// ok is false once the offset is no longer held or the stream has ended.
func (s *Stream) Read(offset uint64, max int) (data []byte, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if offset < s.base || offset > s.base+uint64(len(s.buf)) {
		return nil, false
	}
	start := int(offset - s.base)
	n := min(len(s.buf)-start, max)
	if n == 0 {
		return nil, !s.ended
	}
	return append([]byte(nil), s.buf[start:start+n]...), true
}

// Holds reports whether a resume from offset is possible.
func (s *Stream) Holds(offset uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.ended && offset >= s.base && offset <= s.base+uint64(len(s.buf))
}

// Wait returns when there may be more to read, or the stream has ended.
func (s *Stream) Wait() <-chan struct{} { return s.notify }

// Done is closed when the stream ends; Gone says whether because the block
// closed (close code 4000).
func (s *Stream) Done() <-chan struct{} { return s.done }

func (s *Stream) Gone() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gone
}

func (s *Stream) end(gone bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ended {
		s.ended, s.gone = true, gone
		close(s.done)
	}
}

// Close drops the stream (no client will resume it).
func (s *Stream) Close() {
	s.end(false)
	s.t.mu.Lock()
	delete(s.t.streams, s)
	s.t.mu.Unlock()
}
