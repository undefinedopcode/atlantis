//go:build !windows

package main

import (
	"fmt"
	"os"
)

// consoleModeMain: Windows only (a PTY's mode is read directly).
func consoleModeMain([]string) int {
	fmt.Fprintln(os.Stderr, "atlantis _console-mode: Windows only")
	return 2
}

func setConsoleHelper() {}
