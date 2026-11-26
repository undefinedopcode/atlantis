package proc

import (
	"os"
	"strconv"
	"strings"
)

func path(pid int, what string) string { return "/proc/" + strconv.Itoa(pid) + "/" + what }

func cwd(pid int) string {
	d, _ := os.Readlink(path(pid, "cwd"))
	return d
}

func argv(pid int) []string {
	raw, err := os.ReadFile(path(pid, "cmdline"))
	if err != nil || len(raw) == 0 {
		return nil
	}
	return strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
}

func exe(pid int) string {
	p, _ := os.Readlink(path(pid, "exe"))
	return p
}

func name(pid int) string {
	raw, err := os.ReadFile(path(pid, "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func parent(pid int) int {
	raw, err := os.ReadFile(path(pid, "stat"))
	if err != nil {
		return 0
	}
	// pid (comm) state ppid …; comm may hold spaces and parens.
	s := string(raw)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 2 {
		return 0
	}
	p, _ := strconv.Atoi(f[1])
	return p
}
