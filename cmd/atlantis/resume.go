package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// resumeHelper is "atlantis _resume FILE", which a restored shell runs to
// start a program again as it asked (OSC 7577): FILE holds {argv, cwd}. It
// is read and removed, then the program replaces this process, so it runs
// as the shell's foreground job, found on the shell's PATH, its arguments
// as they were (never shell source).
func resumeHelper(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: atlantis _resume FILE (run by a restored terminal)")
		return 2
	}
	data, err := os.ReadFile(args[0])
	os.Remove(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "atlantis: nothing to resume (%v)\n", err)
		return 1
	}
	var r struct {
		Argv []string `json:"argv"`
		Cwd  string   `json:"cwd"`
	}
	if err := json.Unmarshal(data, &r); err != nil || len(r.Argv) == 0 {
		fmt.Fprintln(os.Stderr, "atlantis: nothing to resume")
		return 1
	}
	if r.Cwd != "" {
		if err := os.Chdir(r.Cwd); err != nil {
			fmt.Fprintf(os.Stderr, "atlantis: not resuming %s: %v\n", r.Argv[0], err)
			return 1
		}
	}
	path, err := exec.LookPath(r.Argv[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "atlantis: not resuming %s: %v\n", r.Argv[0], err)
		return 127
	}
	err = syscall.Exec(path, r.Argv, os.Environ())
	fmt.Fprintf(os.Stderr, "atlantis: not resuming %s: %v\n", r.Argv[0], err)
	return 126
}

// resumeHelperArgv: this binary's _resume, for the server to type.
func resumeHelperArgv() []string {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	return []string{exe, "_resume"}
}
