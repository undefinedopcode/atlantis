package term

import (
	"errors"
	"io"
)

// ptyConn is a program's terminal: a PTY, or on Windows a pseudo console
// (ConPTY). Reads are the program's output, writes its input.
type ptyConn interface {
	io.Reader
	io.Writer
	// Resize sets the size in cells, and in pixels where the platform
	// keeps them.
	Resize(cols, rows, widthPx, heightPx int) error
	Close() error
	// Foreground is the foreground process group (the program at the
	// prompt's place), where the platform has one.
	Foreground() (int, error)
	// InputMode is the terminal's echo, canonical and signal-key settings.
	InputMode() (echo, canonical, signals bool, err error)
}

// ptyProcess is the program started on a ptyConn.
type ptyProcess interface {
	Pid() int
	// Wait waits for the program to exit: its exit status, 128+N for a
	// signal N.
	Wait() int
	// Hangup ends the program and what it started, as a terminal closing
	// does (SIGHUP to its process group; on Windows its job).
	Hangup()
}

// errNoInputMode: the platform's pseudo terminal doesn't show its input
// mode (Windows' ConPTY keeps it to itself).
var errNoInputMode = errors.New("the terminal's input mode isn't available on this platform")
