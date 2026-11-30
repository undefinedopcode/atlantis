//go:build windows

package proc

import (
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// On Windows a process's command line, working directory and environment
// are in its process parameters (through its PEB), read with
// ReadProcessMemory: for this account's processes, of the same bitness
// (atlantis is 64-bit). A shell's own location (PowerShell's) isn't its
// process's working directory: shell integration reports that (OSC 7).

func open(pid int, access uint32) (windows.Handle, bool) {
	if pid <= 0 {
		return 0, false
	}
	h, err := windows.OpenProcess(access, false, uint32(pid))
	return h, err == nil
}

func exe(pid int) string {
	h, ok := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if !ok {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func name(pid int) string {
	if e := exe(pid); e != "" {
		return filepath.Base(e)
	}
	if p, ok := snapshot()[pid]; ok {
		return p.name
	}
	return ""
}

func parent(pid int) int { return snapshot()[pid].parent }

// uid: Windows has SIDs, not uids. 0 for a process that can be looked at
// (this account's), else -1 (gone, or another account's).
func uid(pid int) int {
	h, ok := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if !ok {
		return -1
	}
	windows.CloseHandle(h)
	return 0
}

func tty(int) string { return "" }

func argv(pid int) []string {
	line := params(pid, func(p *windows.RTL_USER_PROCESS_PARAMETERS) windows.NTUnicodeString { return p.CommandLine })
	if line == "" {
		return nil
	}
	args, err := windows.DecomposeCommandLine(line)
	if err != nil {
		return []string{line}
	}
	return args
}

func cwd(pid int) string {
	d := params(pid, func(p *windows.RTL_USER_PROCESS_PARAMETERS) windows.NTUnicodeString {
		return p.CurrentDirectory.DosPath
	})
	// C:\Users\me\ (kept with its slash, but for a drive's root).
	if len(d) > 3 && strings.HasSuffix(d, `\`) {
		d = d[:len(d)-1]
	}
	return d
}

func environ(pid int) []string {
	h, ok := open(pid, windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ)
	if !ok {
		return nil
	}
	defer windows.CloseHandle(h)
	p, ok := readParams(h)
	if !ok || p.Environment == nil {
		return nil
	}
	// EnvironmentSize follows the parameters this struct ends at; read up
	// to 64 KiB and stop at the double NUL.
	buf := make([]uint16, 32<<10)
	var n uintptr
	windows.ReadProcessMemory(h, uintptr(p.Environment), (*byte)(unsafe.Pointer(&buf[0])), uintptr(len(buf)*2), &n)
	buf = buf[:n/2]
	var out []string
	for start := 0; start < len(buf); {
		end := start
		for end < len(buf) && buf[end] != 0 {
			end++
		}
		if end == start {
			break
		}
		out = append(out, string(utf16.Decode(buf[start:end])))
		start = end + 1
	}
	return out
}

// params reads one string of a process's parameters.
func params(pid int, field func(*windows.RTL_USER_PROCESS_PARAMETERS) windows.NTUnicodeString) string {
	h, ok := open(pid, windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ)
	if !ok {
		return ""
	}
	defer windows.CloseHandle(h)
	p, ok := readParams(h)
	if !ok {
		return ""
	}
	s := field(&p)
	if s.Length == 0 || s.Buffer == nil {
		return ""
	}
	buf := make([]uint16, s.Length/2)
	var n uintptr
	if windows.ReadProcessMemory(h, uintptr(unsafe.Pointer(s.Buffer)), (*byte)(unsafe.Pointer(&buf[0])), uintptr(s.Length), &n) != nil {
		return ""
	}
	return string(utf16.Decode(buf[:n/2]))
}

func readParams(h windows.Handle) (windows.RTL_USER_PROCESS_PARAMETERS, bool) {
	var p windows.RTL_USER_PROCESS_PARAMETERS
	var info windows.PROCESS_BASIC_INFORMATION
	if windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil) != nil || info.PebBaseAddress == nil {
		return p, false
	}
	var peb windows.PEB
	var n uintptr
	if windows.ReadProcessMemory(h, uintptr(unsafe.Pointer(info.PebBaseAddress)), (*byte)(unsafe.Pointer(&peb)), unsafe.Sizeof(peb), &n) != nil || peb.ProcessParameters == nil {
		return p, false
	}
	if windows.ReadProcessMemory(h, uintptr(unsafe.Pointer(peb.ProcessParameters)), (*byte)(unsafe.Pointer(&p)), unsafe.Sizeof(p), &n) != nil {
		return p, false
	}
	return p, true
}

type entry struct {
	parent int
	name   string
}

// snapshot: every process's parent and name (Toolhelp), taken at most
// every quarter second: a foreground look walks several parents.
var snap struct {
	sync.Mutex
	at    time.Time
	procs map[int]entry
}

func snapshot() map[int]entry {
	snap.Lock()
	defer snap.Unlock()
	if snap.procs != nil && time.Since(snap.at) < 250*time.Millisecond {
		return snap.procs
	}
	procs := map[int]entry{}
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err == nil {
		defer windows.CloseHandle(h)
		var e windows.ProcessEntry32
		e.Size = uint32(unsafe.Sizeof(e))
		for err = windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
			procs[int(e.ProcessID)] = entry{int(e.ParentProcessID), windows.UTF16ToString(e.ExeFile[:])}
		}
	}
	snap.procs, snap.at = procs, time.Now()
	return procs
}

// Children: the processes whose parent is pid (as the snapshot has them;
// a pid's parent may have been reused since, so check the start times).
func Children(pid int) []int {
	var out []int
	for p, e := range snapshot() {
		if e.parent == pid && p != pid {
			out = append(out, p)
		}
	}
	return out
}

// Created: when a process started (0 if it can't be read).
func Created(pid int) int64 {
	h, ok := open(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if !ok {
		return 0
	}
	defer windows.CloseHandle(h)
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) != nil {
		return 0
	}
	return created.Nanoseconds()
}
