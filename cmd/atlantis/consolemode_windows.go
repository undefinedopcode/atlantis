//go:build windows

package main

import (
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/windows"

	"github.com/undefinedopcode/atlantis/internal/term"
)

var (
	kernel32          = windows.NewLazySystemDLL("kernel32.dll")
	procAttachConsole = kernel32.NewProc("AttachConsole")
	procFreeConsole   = kernel32.NewProc("FreeConsole")
)

// consoleModeMain (atlantis _console-mode PID): the input mode of the
// console PID is attached to (a block's pseudo console), printed as a
// number. A process has one console, so this is a process of its own: the
// server's console (or none, as a service) stays as it is.
func consoleModeMain(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: atlantis _console-mode PID")
		return 2
	}
	pid, err := strconv.Atoi(args[0])
	if err != nil || pid <= 0 {
		fmt.Fprintln(os.Stderr, "atlantis _console-mode: not a pid:", args[0])
		return 2
	}
	procFreeConsole.Call()
	if r, _, err := procAttachConsole.Call(uintptr(pid)); r == 0 {
		fmt.Fprintf(os.Stderr, "atlantis _console-mode: attaching to %d's console: %v\n", pid, err)
		return 1
	}
	name, _ := windows.UTF16PtrFromString("CONIN$")
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, "atlantis _console-mode: the console's input:", err)
		return 1
	}
	defer windows.CloseHandle(h)
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		fmt.Fprintln(os.Stderr, "atlantis _console-mode:", err)
		return 1
	}
	fmt.Println(mode)
	return 0
}

// setConsoleHelper: how the terminals read a pseudo console's input mode.
func setConsoleHelper() {
	if exe, err := helperExecutable(); err == nil {
		term.ConsoleModeHelper = []string{exe, "_console-mode"}
	}
}
