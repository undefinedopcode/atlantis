// Package proc describes other processes: their working directory, argv,
// executable, short name and parent. From /proc on Linux and from libproc and
// sysctl on macOS; elsewhere nothing is known. Each call that can't find out
// (no such process, not allowed, no support) gives the zero value.
package proc

// Cwd is the process's working directory.
func Cwd(pid int) string { return cwd(pid) }

// Argv is the process's argument vector, as it was started.
func Argv(pid int) []string { return argv(pid) }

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
