//go:build windows

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	winio "github.com/tailscale/go-winio"
	"golang.org/x/sys/windows"

	"github.com/undefinedopcode/atlantis/internal/identity"
)

// defaultSocket is the server's named pipe: \\.\pipe\atlantis-<SID>, as
// Rex names its own rex-<SID>.
func defaultSocket() string {
	sid, err := identity.OwnSID()
	if err != nil {
		return `\\.\pipe\atlantis`
	}
	return `\\.\pipe\atlantis-` + sid
}

// listenLocal listens on the named pipe, for local callers: only this
// account (and SYSTEM) may open it, and identity checks the caller's
// token. A pipe name already taken is another server's.
func listenLocal(pipe string) (l net.Listener, endpoint, transport string, cleanup func(), err error) {
	sid, err := identity.OwnSID()
	if err != nil {
		return nil, "", "", nil, err
	}
	// Protected (no inherited entries): full access for this account and
	// SYSTEM, nobody else.
	sd := fmt.Sprintf("D:P(A;;GA;;;%s)(A;;GA;;;SY)", sid)
	l, err = winio.ListenPipe(pipe, &winio.PipeConfig{SecurityDescriptor: sd, InputBufferSize: 64 << 10, OutputBufferSize: 64 << 10})
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, "", "", nil, fmt.Errorf("%s: another server is listening", pipe)
		}
		return nil, "", "", nil, err
	}
	name := pipe[len(`\\.\pipe\`):]
	return l, "npipe:////./pipe/" + name, "named_pipe", func() {}, nil
}

// detachedAttrs: how to start the server detached, tried in order: no
// console of its own, in a process group of its own, and out of the job
// of the terminal it was started from (so closing that terminal doesn't
// end it); a job that doesn't allow that refuses it, so then in the job.
func detachedAttrs() []*syscall.SysProcAttr {
	const flags = windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP
	return []*syscall.SysProcAttr{
		{CreationFlags: flags | windows.CREATE_BREAKAWAY_FROM_JOB, HideWindow: true},
		{CreationFlags: flags, HideWindow: true},
	}
}

func processAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	ev, _ := windows.WaitForSingleObject(h, 0)
	return ev == uint32(windows.WAIT_TIMEOUT)
}

// terminalOf: Claude Code's resume report goes to its terminal, which
// Windows doesn't let another process open.
func terminalOf(pid int) (*os.File, error) {
	return nil, fmt.Errorf("no terminal to report on: not on Windows (claude's pid %d)", pid)
}
