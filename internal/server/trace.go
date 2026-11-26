package server

import (
	"fmt"
	"sync"
	"time"
)

// traceMax is how much of a message a trace line keeps.
const traceMax = 4096

var traceMu sync.Mutex

// trace writes one control message to Options.Trace: the time, the client,
// "->" for one it sent and "<-" for one sent to it, and the JSON (cut at
// traceMax bytes). For seeing what another client sends and expects.
func (s *Server) trace(c *client, dir string, msg []byte) {
	s.traceAs(c.id, dir, msg)
}

// traceAs is trace before there is a client: who, as a connection's remote
// address.
func (s *Server) traceAs(who, dir string, msg []byte) {
	w := s.opts.Trace
	if w == nil {
		return
	}
	body, cut := msg, ""
	if len(body) > traceMax {
		body, cut = body[:traceMax], fmt.Sprintf(" …(%d bytes)", len(msg))
	}
	traceMu.Lock()
	defer traceMu.Unlock()
	fmt.Fprintf(w, "%s %s %s %s%s\n", time.Now().Format("15:04:05.000"), who, dir, body, cut)
}
