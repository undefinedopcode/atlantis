//go:build windows

package config

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// detachProcess starts a detached command in a process group of its own.
func detachProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}

var windowsSignals = map[string]syscall.Signal{
	"SIGHUP": syscall.SIGHUP, "SIGINT": syscall.SIGINT, "SIGQUIT": syscall.SIGQUIT,
	"SIGKILL": syscall.SIGKILL, "SIGTERM": syscall.SIGTERM,
}

func signalByName(name string) (syscall.Signal, bool) {
	n := strings.ToUpper(name)
	if !strings.HasPrefix(n, "SIG") {
		n = "SIG" + n
	}
	s, ok := windowsSignals[n]
	return s, ok
}

func signalName(s syscall.Signal) string {
	for n, v := range windowsSignals {
		if v == s {
			return n
		}
	}
	return s.String()
}

// sendSignal: Windows can only end a process; every signal does that.
func sendSignal(p *os.Process, s syscall.Signal) error {
	return p.Kill()
}
