package proc

/*
#include <libproc.h>
#include <string.h>
#include <sys/param.h>
#include <sys/proc_info.h>

// The working directory's path, into buf (MAXPATHLEN); 0 if unknown.
static int pid_cwd(int pid, char *buf) {
	struct proc_vnodepathinfo info;
	int n = proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &info, sizeof info);
	if (n != (int)sizeof info) return 0;
	strlcpy(buf, info.pvi_cdir.vip_path, MAXPATHLEN);
	return 1;
}
*/
import "C"

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/unix"
)

func cwd(pid int) string {
	buf := make([]byte, C.MAXPATHLEN)
	if C.pid_cwd(C.int(pid), (*C.char)(unsafe.Pointer(&buf[0]))) == 0 {
		return ""
	}
	return cstring(buf)
}

func exe(pid int) string {
	buf := make([]byte, C.PROC_PIDPATHINFO_MAXSIZE)
	if C.proc_pidpath(C.int(pid), unsafe.Pointer(&buf[0]), C.uint32_t(len(buf))) <= 0 {
		return ""
	}
	return cstring(buf)
}

// procargs: kern.procargs2 is argc (int32), the executable's path, NULs to
// align, then the arguments and the environment, each NUL-ended.
func procargs(pid int) (argv, env []string) {
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(raw) < 4 {
		return nil, nil
	}
	argc := int(binary.LittleEndian.Uint32(raw))
	rest := raw[4:]
	i := bytes.IndexByte(rest, 0)
	if i < 0 {
		return nil, nil
	}
	rest = rest[i:]
	for len(rest) > 0 && rest[0] == 0 {
		rest = rest[1:]
	}
	var all []string
	for len(rest) > 0 {
		j := bytes.IndexByte(rest, 0)
		if j < 0 {
			all = append(all, string(rest))
			break
		}
		if j == 0 && len(all) >= argc {
			break // the padding after the environment
		}
		all = append(all, string(rest[:j]))
		rest = rest[j+1:]
	}
	if len(all) <= argc {
		return all, nil
	}
	return all[:argc], all[argc:]
}

func argv(pid int) []string {
	a, _ := procargs(pid)
	if len(a) == 0 {
		return nil
	}
	return a
}

func environ(pid int) []string {
	_, e := procargs(pid)
	return e
}

func kinfo(pid int) *unix.KinfoProc {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || int(k.Proc.P_pid) != pid {
		return nil
	}
	return k
}

func name(pid int) string {
	k := kinfo(pid)
	if k == nil {
		return ""
	}
	comm := k.Proc.P_comm[:]
	b := make([]byte, 0, len(comm))
	for _, c := range comm {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

func parent(pid int) int {
	k := kinfo(pid)
	if k == nil {
		return 0
	}
	return int(k.Eproc.Ppid)
}

func uid(pid int) int {
	if k := kinfo(pid); k != nil {
		return int(k.Eproc.Ucred.Uid)
	}
	return -1
}

func cstring(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// tty: the controlling terminal's device, found among /dev/ttys*.
func tty(pid int) string {
	k := kinfo(pid)
	if k == nil || k.Eproc.Tdev == -1 {
		return ""
	}
	want := uint64(uint32(k.Eproc.Tdev))
	matches, _ := filepath.Glob("/dev/ttys*")
	for _, m := range matches {
		var st unix.Stat_t
		if unix.Stat(m, &st) == nil && uint64(uint32(st.Rdev)) == want {
			return m
		}
	}
	return ""
}
