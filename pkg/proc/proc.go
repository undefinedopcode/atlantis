// Package proc describes other processes: their working directory, argv,
// executable, short name and parent. From /proc on Linux and from libproc and
// sysctl on macOS; elsewhere nothing is known. Each call that can't find out
// (no such process, not allowed, no support) gives the zero value.
package proc

import "strings"

// Cwd is the process's working directory.
func Cwd(pid int) string { return cwd(pid) }

// Argv is the process's argument vector, as it was started.
func Argv(pid int) []string { return argv(pid) }

// Env is a variable in the process's environment, as it was started (""
// if unset or unreadable).
func Env(pid int, key string) string {
	for _, kv := range environ(pid) {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			return v
		}
	}
	return ""
}

// Environ is the process's environment as it was started, NAME=value.
func Environ(pid int) []string { return environ(pid) }

// Exe is the path of the process's executable.
func Exe(pid int) string { return exe(pid) }

// Name is the process's short name (Linux's comm; macOS's p_comm), at most
// 15 or 16 bytes, truncated by the kernel.
func Name(pid int) string { return name(pid) }

// Parent is the process's parent's pid.
func Parent(pid int) int { return parent(pid) }

// TTY is the path of the process's controlling terminal ("/dev/pts/3",
// "/dev/ttys004"), or "".
func TTY(pid int) string { return tty(pid) }

// UID is the user ID a process runs as, or -1 if it can't be read.
func UID(pid int) int { return uid(pid) }

// Listener is a listening TCP socket.
type Listener struct {
	Address string // an IP literal; IPv4 mapped into IPv6 as plain IPv4
	Port    int
	Inode   uint64
}

// Listening is every listening TCP socket the system shows, by socket
// inode; false if it can't list them (unsupported here).
func Listening() (map[uint64]Listener, bool) { return listening() }

// Sockets is the inodes of the sockets a process holds open; false if its
// descriptors can't be read (another user's process).
func Sockets(pid int) ([]uint64, bool) { return sockets(pid) }

// Parents is every process's parent, in one look.
func Parents() map[int]int { return parents() }

// StartTime orders processes by when they started (0 if unknown).
func StartTime(pid int) uint64 { return startTime(pid) }
