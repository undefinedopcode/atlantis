package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// resumeHelper is "atlantis _resume FILE", which a restored shell runs to
// start a program again as it asked (OSC 7577): FILE holds {argv, cwd,
// env?, after_pid?}; env is NAME=value, set over the shell's environment
// (the variables the trust rule keeps); with after_pid (atlantis import tmux, moving a program from
// tmux) it first waits, up to 10 s, for that process to be gone, so the
// two never run at once. It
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
		Argv     []string `json:"argv"`
		Cwd      string   `json:"cwd"`
		Env      []string `json:"env"`
		AfterPid int      `json:"after_pid"`
	}
	if err := json.Unmarshal(data, &r); err != nil || len(r.Argv) == 0 {
		fmt.Fprintln(os.Stderr, "atlantis: nothing to resume")
		return 1
	}
	if r.AfterPid > 0 {
		deadline := time.Now().Add(10 * time.Second)
		for processAlive(r.AfterPid) {
			if time.Now().After(deadline) {
				fmt.Fprintf(os.Stderr, "atlantis: not resuming %s: process %d is still running\n", r.Argv[0], r.AfterPid)
				return 1
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	if r.Cwd != "" {
		if err := os.Chdir(r.Cwd); err != nil {
			fmt.Fprintf(os.Stderr, "atlantis: not resuming %s: %v\n", r.Argv[0], err)
			return 1
		}
	}
	for _, kv := range r.Env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			os.Setenv(k, v) // before the lookup: a kept PATH counts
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

// helperExecutable: this program's path, for its _resume helper (a test
// sets it to a built atlantis).
var helperExecutable = os.Executable

// resumeHelperArgv: this binary's _resume, for the server to type.
func resumeHelperArgv() []string {
	exe, err := helperExecutable()
	if err != nil {
		return nil
	}
	return []string{exe, "_resume"}
}
