package term

import "time"

// terminal.process_changed, as Rex sends it: Rex doesn't poll. It looks at
// the foreground process when the program starts, and a moment after the
// program writes output or is sent input, and sends the event when the
// process differs from the one it last saw: another pid, or the same pid
// now running another program (an exec). So a program that execs without
// writing anything isn't seen until it does. Probed on Rex
// 0.1.0-snapshot.2705 (2026-11-28): the event came about 100 ms after the
// output that showed the change.
//
// A process call looks too (ObserveForeground), so a client that was told
// a pid is the foreground hears when it no longer is, even if the program
// came and went between two looks: puddle's hello, checked with process,
// then the program stopped at once.
//
// The event carries the pid; the server describes it (foreground and
// ancestors) and adds the generation, which counts this terminal's
// process_changed events from 1.

const foregroundDelay = 100 * time.Millisecond

// pokeForeground asks for a foreground check soon, unless one is already
// due, and counts the output or input (IOCount). Safe with or without t.mu
// held.
func (t *Terminal) pokeForeground() {
	t.io.Add(1)
	if t.fgDue.CompareAndSwap(false, true) {
		time.AfterFunc(foregroundDelay, t.checkForeground)
	}
}

// IOCount goes up with the terminal's output and input: the server's port
// scans look more often while it does.
func (t *Terminal) IOCount() uint64 { return t.io.Load() }

func (t *Terminal) checkForeground() {
	t.mu.Lock()
	t.fgDue.Store(false)
	t.observeLocked()
	t.flushLocked()
}

// ObserveForeground is Foreground, noting what it found as a look would
// (a process_changed event if it differs from the last look).
func (t *Terminal) ObserveForeground() int {
	t.mu.Lock()
	fg := t.observeLocked()
	t.flushLocked()
	return fg
}

// observeLocked looks at the foreground process and queues
// process_changed if it isn't the one last seen.
func (t *Terminal) observeLocked() int {
	if t.closed {
		return 0
	}
	fg, name := t.foregroundLocked(), ""
	if fg > 0 && t.ProcessName != nil {
		name = t.ProcessName(fg)
	}
	if t.fgGen > 0 && fg == t.fgPid && name == t.fgName {
		return fg
	}
	t.fgPid, t.fgName = fg, name
	t.fgGen++
	t.pending = append(t.pending, Event{"process_changed", map[string]any{"generation": t.fgGen, "pid": fg}})
	return fg
}
