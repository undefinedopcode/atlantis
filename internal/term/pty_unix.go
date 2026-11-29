//go:build !windows

package term

import (
	"math"
	"os"
	"os/exec"
	"syscall"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// defaultShell runs when there's no login shell to be found.
const defaultShell = "/bin/sh"

// shellCommand is a login shell, as a terminal window starts one: "-zsh"
// as argv[0].
func shellCommand(shell string) *exec.Cmd {
	cmd := exec.Command(shell)
	cmd.Args = []string{"-" + baseName(shell)}
	return cmd
}

type unixPty struct{ f *os.File }

type unixProcess struct{ cmd *exec.Cmd }

func startPty(cmd *exec.Cmd, cols, rows int) (ptyConn, ptyProcess, error) {
	f, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
	if err != nil {
		return nil, nil, err
	}
	return &unixPty{f}, &unixProcess{cmd}, nil
}

func (p *unixPty) Read(b []byte) (int, error)  { return p.f.Read(b) }
func (p *unixPty) Write(b []byte) (int, error) { return p.f.Write(b) }
func (p *unixPty) Close() error                { return p.f.Close() }

func (p *unixPty) Resize(cols, rows, widthPx, heightPx int) error {
	return pty.Setsize(p.f, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows),
		X: uint16(min(widthPx, math.MaxUint16)), Y: uint16(min(heightPx, math.MaxUint16))})
}

func (p *unixPty) Foreground() (int, error) {
	return unix.IoctlGetInt(int(p.f.Fd()), unix.TIOCGPGRP)
}

func (p *unixPty) InputMode() (echo, canonical, signals bool, err error) {
	tio, err := unix.IoctlGetTermios(int(p.f.Fd()), ioctlGetTermios)
	if err != nil {
		return false, false, false, err
	}
	return tio.Lflag&unix.ECHO != 0, tio.Lflag&unix.ICANON != 0, tio.Lflag&unix.ISIG != 0, nil
}

func (p *unixProcess) Pid() int {
	if p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

func (p *unixProcess) Wait() int {
	p.cmd.Wait()
	code := p.cmd.ProcessState.ExitCode()
	if ws, ok := p.cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		code = 128 + int(ws.Signal())
	}
	return code
}

func (p *unixProcess) Hangup() {
	if p.cmd.Process != nil {
		syscall.Kill(-p.cmd.Process.Pid, syscall.SIGHUP)
	}
}

// sameSession: pid is alive and in the session leader leads.
func sameSession(leader, pid int) bool {
	sid, err := unix.Getsid(pid)
	return err == nil && sid == leader
}

func processAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}
