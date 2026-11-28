package server

import (
	"context"
	"encoding/json"
	"sync"
)

// queue holds a connection's outgoing messages in order. A client that falls
// too far behind is disconnected rather than buffered without limit.
type queue struct {
	mu     sync.Mutex
	items  [][]byte
	size   int
	ready  chan struct{}
	closed bool
}

const maxQueued = 64 << 20

func newQueue() *queue { return &queue{ready: make(chan struct{}, 1)} }

// push queues a message; false means the connection should be dropped.
func (q *queue) push(v any) bool {
	data, err := json.Marshal(v)
	if err != nil {
		return false
	}
	return q.pushBytes(data)
}

// pushBytes queues a message already encoded.
func (q *queue) pushBytes(data []byte) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.size+len(data) > maxQueued {
		return false
	}
	q.items = append(q.items, data)
	q.size += len(data)
	select {
	case q.ready <- struct{}{}:
	default:
	}
	return true
}

// next waits for the next message.
func (q *queue) next(ctx context.Context) ([]byte, bool) {
	for {
		q.mu.Lock()
		if len(q.items) > 0 {
			data := q.items[0]
			q.items[0] = nil
			q.items = q.items[1:]
			q.size -= len(data)
			q.mu.Unlock()
			return data, true
		}
		closed := q.closed
		q.mu.Unlock()
		if closed {
			return nil, false
		}
		select {
		case <-q.ready:
		case <-ctx.Done():
			return nil, false
		}
	}
}

func (q *queue) close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	select {
	case q.ready <- struct{}{}:
	default:
	}
}

// pump runs work later, in order, off the caller's stack: terminal events,
// which arrive while a terminal's lock may be held under the server's.
type pump struct {
	mu     sync.Mutex
	work   []func()
	ready  chan struct{}
	closed bool
}

func newPump() *pump {
	p := &pump{ready: make(chan struct{}, 1)}
	go func() {
		for range p.ready {
			for {
				p.mu.Lock()
				if len(p.work) == 0 {
					p.mu.Unlock()
					break
				}
				f := p.work[0]
				p.work = p.work[1:]
				p.mu.Unlock()
				f()
			}
		}
	}()
	return p
}

func (p *pump) later(f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.work = append(p.work, f)
	select {
	case p.ready <- struct{}{}:
	default:
	}
}

func (p *pump) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.closed = true
		close(p.ready)
	}
}
