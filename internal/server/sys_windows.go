//go:build windows

package server

import (
	"os"
	"os/exec"

	"golang.org/x/sys/windows"
)

// defaultShell, as Rex has it on Windows: the first of pwsh.exe and
// powershell.exe on PATH, else %ComSpec%. Not $SHELL: Windows' sshd sets
// it to its own default shell (cmd.exe).
func defaultShell() string {
	for _, name := range []string{"pwsh.exe", "powershell.exe"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	if s := os.Getenv("ComSpec"); s != "" {
		return s
	}
	return "cmd.exe"
}

func processAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	ev, _ := windows.WaitForSingleObject(h, 0)
	return ev == uint32(windows.WAIT_TIMEOUT)
}

// canWrite and canRead: whether the server may write in a directory, or
// read a file. Windows has no access(2) for this: tried.
func canWrite(dir string) bool {
	f, err := os.CreateTemp(dir, ".atlantis-write-check-*")
	if err != nil {
		return false
	}
	f.Close()
	os.Remove(f.Name())
	return true
}

func canRead(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// freeSpace: the bytes free for the server on dir's volume.
func freeSpace(dir string) (int64, bool) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, false
	}
	var free uint64
	if windows.GetDiskFreeSpaceEx(p, &free, nil, nil) != nil {
		return 0, false
	}
	return int64(free), true
}
