package server

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/undefinedopcode/atlantis/internal/proc"
	"github.com/undefinedopcode/atlantis/internal/term"
)

// A terminal's listening TCP ports (the ports method, API revision 15) and
// ports_changed (revision 16), as Rex has them: the ports that the
// terminal's program and its descendants listen on, each with the process
// that holds it; ports_changed carries the whole new reply whenever the
// set of ports (or who holds them) changes. Rex says it looks "every
// second while there is output or input in any terminal and every 5
// minutes at most while nothing happens, and also when asked". Probed on
// Rex 0.1.0-snapshot.2705, it told a port opened or closed by a silent
// program, or by a background job, within the second, even 110 s after
// the last output. So here: every second while any terminal has had
// output or input in the last 5 minutes or runs a program in the
// foreground, else every 5 minutes; and when asked.

const (
	portsEvery = time.Second
	portsIdle  = 5 * time.Minute
)

// portState is what the scans of one terminal have seen.
type portState struct {
	seen   map[portKey]time.Time // first seen, for each address, port and holder
	procs  map[int]object        // each holder, described when first seen
	last   string                // the set last told (ports_changed)
	exists bool                  // touched by this round's scan
}

type portKey struct {
	address string
	port    int
	pid     int
}

type portScanner struct {
	mu     sync.Mutex
	states map[string]*portState // by block
}

func newPortScanner() *portScanner { return &portScanner{states: map[string]*portState{}} }

// world is one look at the system, shared by the terminals scanned at once.
type world struct {
	listeners map[uint64]proc.Listener
	ok        bool
	children  map[int][]int
}

func lookAtWorld() *world {
	w := &world{children: map[int][]int{}}
	w.listeners, w.ok = proc.Listening()
	if !w.ok {
		return w
	}
	for pid, pp := range proc.Parents() {
		w.children[pp] = append(w.children[pp], pid)
	}
	return w
}

// scan is a terminal's ports reply now, and whether the set changed since
// it was last told (and so ports_changed is due).
func (ps *portScanner) scan(blockID string, root int, w *world) (object, bool) {
	if !w.ok {
		return object{"status": "unsupported", "ports": []any{}, "processes": []any{}}, false
	}
	status := "ok"
	type holder struct {
		pid   int
		start uint64
	}
	held := map[[2]any]holder{} // address, port → the first-started holder
	var tree []int              // the program and its descendants; none once it has exited
	if root > 0 {
		tree = append(tree, root)
	}
	for i := 0; i < len(tree); i++ {
		tree = append(tree, w.children[tree[i]]...)
	}
	for _, pid := range tree {
		inodes, ok := proc.Sockets(pid)
		if !ok {
			status = "partial"
			continue
		}
		for _, ino := range inodes {
			l, found := w.listeners[ino]
			if !found {
				continue
			}
			k := [2]any{l.Address, l.Port}
			start := proc.StartTime(pid)
			if h, dup := held[k]; !dup || start < h.start || start == h.start && pid < h.pid {
				held[k] = holder{pid, start}
			}
		}
	}

	ps.mu.Lock()
	defer ps.mu.Unlock()
	st := ps.states[blockID]
	if st == nil {
		st = &portState{seen: map[portKey]time.Time{}, procs: map[int]object{}}
		ps.states[blockID] = st
	}
	st.exists = true
	now := time.Now().UTC().Truncate(time.Second)
	keys := make([]portKey, 0, len(held))
	for k, h := range held {
		keys = append(keys, portKey{k[0].(string), k[1].(int), h.pid})
	}
	slices.SortFunc(keys, func(a, b portKey) int {
		if a.port != b.port {
			return a.port - b.port
		}
		return strings.Compare(a.address, b.address)
	})
	seen := map[portKey]time.Time{}
	var ports, processes []any
	var sig strings.Builder
	pids := map[int]bool{}
	for _, k := range keys {
		at, ok := st.seen[k]
		if !ok {
			at = now
		}
		seen[k] = at
		ports = append(ports, object{"port": k.port, "address": k.address, "protocol": "tcp",
			"first_seen_at": at.Format(time.RFC3339), "pid": k.pid})
		fmt.Fprintf(&sig, "%s|%d|%d;", k.address, k.port, k.pid)
		pids[k.pid] = true
	}
	st.seen = seen
	held2 := make([]int, 0, len(pids))
	for pid := range pids {
		held2 = append(held2, pid)
	}
	slices.Sort(held2)
	for pid := range st.procs {
		if !pids[pid] {
			delete(st.procs, pid)
		}
	}
	for _, pid := range held2 {
		d := st.procs[pid]
		if d == nil {
			if d = describeProcess(pid); d == nil {
				continue // gone since: a pid with no entry
			}
			st.procs[pid] = d
		}
		processes = append(processes, d)
	}
	if ports == nil {
		ports = []any{}
	}
	if processes == nil {
		processes = []any{}
	}
	changed := sig.String() != st.last
	st.last = sig.String()
	return object{"status": status, "ports": ports, "processes": processes}, changed
}

// sweep drops the states of blocks no scan touched since the last sweep.
func (ps *portScanner) sweep() {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for id, st := range ps.states {
		if !st.exists {
			delete(ps.states, id)
		}
		st.exists = false
	}
}

// portWatcher scans every terminal each second while any of them has
// output or input, and at least every 5 minutes, sending ports_changed.
func (s *Server) portWatcher() {
	tick := time.NewTicker(portsEvery)
	defer tick.Stop()
	var lastIO uint64
	var lastScan, lastActive time.Time
	for {
		select {
		case <-tick.C:
		case <-s.stopSaving:
			return
		}
		type target struct {
			session, block string
			t              *term.Terminal
		}
		var targets []target
		var io uint64
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		for _, v := range s.sessions {
			for id, b := range v.Blocks {
				if t := termOf(b); t != nil {
					targets = append(targets, target{v.ID, id, t})
					io += t.IOCount()
				}
			}
		}
		s.mu.Unlock()
		busy := io != lastIO
		for _, tg := range targets {
			if fg := tg.t.Foreground(); !busy && fg > 0 && fg != tg.t.Pid() {
				busy = true
			}
		}
		lastIO = io
		if busy {
			lastActive = time.Now()
		}
		if time.Since(lastActive) >= portsIdle && time.Since(lastScan) < portsIdle {
			continue
		}
		lastScan = time.Now()
		w := lookAtWorld()
		if !w.ok {
			continue
		}
		for _, tg := range targets {
			reply, changed := s.portScan.scan(tg.block, tg.t.Pid(), w)
			if changed {
				s.mu.Lock()
				s.portsChangedLocked(tg.block, reply)
				s.mu.Unlock()
			}
		}
		s.portScan.sweep()
	}
}

// portsChangedLocked sends ports_changed for a block, if it is still in a
// session.
func (s *Server) portsChangedLocked(blockID string, reply object) {
	if v := s.sessionOf(blockID); v != nil {
		s.sessionEventLocked(v.ID, "block_event", object{"block_id": blockID, "creator_name": terminalCreator,
			"name": "ports_changed", "payload": reply})
	}
}

// portsLocked is the ports method: a scan of the terminal now, which also
// tells ports_changed if the set changed.
func (s *Server) portsLocked(blockID string, t *term.Terminal) object {
	reply, changed := s.portScan.scan(blockID, t.Pid(), lookAtWorld())
	if changed {
		s.portsChangedLocked(blockID, reply)
	}
	return reply
}
