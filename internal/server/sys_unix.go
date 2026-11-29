//go:build !windows

package server

import (
	"os"
	"syscall"
)

// defaultShell: the login shell, $SHELL, else /bin/sh.
func defaultShell() string {
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	return "/bin/sh"
}

func processAlive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// canWrite and canRead: whether the server may write in a directory, or
// read a file (access(2)).
func canWrite(dir string) bool { return syscall.Access(dir, 2 /* W_OK */) == nil }
func canRead(p string) bool    { return syscall.Access(p, 4 /* R_OK */) == nil }

// freeSpace: the bytes free for the server in the file system of dir.
func freeSpace(dir string) (int64, bool) {
	var st syscall.Statfs_t
	if syscall.Statfs(dir, &st) != nil {
		return 0, false
	}
	return int64(st.Bavail) * int64(st.Bsize), true
}
