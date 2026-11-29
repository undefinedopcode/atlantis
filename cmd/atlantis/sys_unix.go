//go:build !windows

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/undefinedopcode/atlantis/internal/proc"
)

func defaultSocket() string {
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		return filepath.Join(dir, "atlantis", "control.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("atlantis-%d", os.Getuid()), "control.sock")
}

// listenLocal listens on the Unix socket, for local callers (by uid); a
// stale one from a server that's gone is replaced. cleanup removes it.
func listenLocal(sock string) (l net.Listener, endpoint, transport string, cleanup func(), err error) {
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		return nil, "", "", nil, err
	}
	if c, err := net.Dial("unix", sock); err == nil {
		c.Close()
		return nil, "", "", nil, fmt.Errorf("%s: another server is listening", sock)
	}
	os.Remove(sock)
	if l, err = net.Listen("unix", sock); err != nil {
		return nil, "", "", nil, err
	}
	os.Chmod(sock, 0o600)
	return l, "unix://" + sock, "unix", func() { os.Remove(sock) }, nil
}

// detachedAttrs: how to start the server detached, tried in order: a
// session of its own, so the terminal (or ssh connection) ending doesn't
// take it down.
func detachedAttrs() []*syscall.SysProcAttr { return []*syscall.SysProcAttr{{Setsid: true}} }

func processAlive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// terminalOf opens the terminal to report on: Claude Code's own (the hook
// has none of its own: it runs in a session of its own), else ours.
func terminalOf(pid int) (*os.File, error) {
	if t := proc.TTY(pid); t != "" {
		if f, err := os.OpenFile(t, os.O_WRONLY|unix.O_NOCTTY, 0); err == nil {
			return f, nil
		}
	}
	if f, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0); err == nil {
		return f, nil
	}
	return nil, fmt.Errorf("no terminal to report on (claude's, pid %d, or the hook's)", pid)
}
