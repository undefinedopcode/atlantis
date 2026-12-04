//go:build windows

package term

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/undefinedopcode/atlantis/pkg/proc"
)

// defaultShell runs when there's no shell to be found.
const defaultShell = "powershell.exe"

// conPty is a pseudo console: the program's input and output over pipes.
type conPty struct {
	console windows.Handle
	in      *os.File // the program's input (our end)
	out     *os.File // its output (our end)
	once    sync.Once
	proc    *conProcess // the program on it (Foreground)
}

// conProcess is a program on a pseudo console, in a job of its own: what
// it starts is ended with it (Hangup), and is known to be its (sameSession).
// Where security software refuses job objects (BeyondTrust Privilege
// Management: "AssignProcessToJobObject: Access is denied"), the program
// runs without one, as Rex's do since 1.0: job is 0, and its processes are
// the ones it started, found by their parents (processTree).
type conProcess struct {
	pid     int
	process windows.Handle
	job     windows.Handle // 0: none
	conn    *conPty
}

// jobs: each running program's job (0 for none), by its pid (sameSession).
var jobs sync.Map

// noJobs makes every program run without a job, as where they're refused
// (for tests).
var noJobs bool

// newJob: a job whose processes end when it's closed.
func newJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

// processTree: the program and what it started, and what they started, now:
// each a child of one already in, started no earlier than it (a pid reused
// since isn't its child).
func processTree(root int) map[int]bool {
	out := map[int]bool{}
	if !processAlive(root) {
		return out
	}
	out[root] = true
	queue := []int{root}
	for len(queue) > 0 && len(out) < 4096 {
		cur := queue[0]
		queue = queue[1:]
		created := proc.Created(cur)
		for _, child := range proc.Children(cur) {
			if !out[child] && proc.Created(child) >= created {
				out[child] = true
				queue = append(queue, child)
			}
		}
	}
	return out
}

// members: the program's processes now, by its job or, without one, its
// tree.
func (p *conProcess) members() (map[int]bool, error) {
	if p.job == 0 {
		return processTree(p.pid), nil
	}
	return jobPids(p.job)
}

func startPty(cmd *exec.Cmd, cols, rows int) (ptyConn, ptyProcess, error) {
	var inR, inW, outR, outW windows.Handle
	if err := windows.CreatePipe(&inR, &inW, nil, 0); err != nil {
		return nil, nil, err
	}
	if err := windows.CreatePipe(&outR, &outW, nil, 0); err != nil {
		windows.CloseHandle(inR)
		windows.CloseHandle(inW)
		return nil, nil, err
	}
	// Ours once the console has them (it holds its own).
	defer windows.CloseHandle(inR)
	defer windows.CloseHandle(outW)
	conn := &conPty{in: os.NewFile(uintptr(inW), "conpty-in"), out: os.NewFile(uintptr(outR), "conpty-out")}
	if err := windows.CreatePseudoConsole(windows.Coord{X: int16(cols), Y: int16(rows)}, inR, outW, 0, &conn.console); err != nil {
		conn.in.Close()
		conn.out.Close()
		return nil, nil, err
	}
	p, err := startOnConsole(cmd, conn.console)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	p.conn, conn.proc = conn, p
	return conn, p, nil
}

func startOnConsole(cmd *exec.Cmd, console windows.Handle) (*conProcess, error) {
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return nil, err
	}
	defer attrs.Delete()
	// The attribute's value is the console handle itself.
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
		*(*unsafe.Pointer)(unsafe.Pointer(&console)), unsafe.Sizeof(console)); err != nil {
		return nil, err
	}
	si := &windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(*si))
	// Not the server's own stdio (redirected to its log): everything
	// through the pseudo console.
	si.Flags |= windows.STARTF_USESTDHANDLES

	app, err := windows.UTF16PtrFromString(cmd.Path)
	if err != nil {
		return nil, err
	}
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(cmd.Args))
	if err != nil {
		return nil, err
	}
	var dir *uint16
	if cmd.Dir != "" {
		if dir, err = windows.UTF16PtrFromString(windowsDir(cmd.Dir)); err != nil {
			return nil, err
		}
	}
	env, err := envBlock(cmd.Env)
	if err != nil {
		return nil, err
	}

	job, err := newJob()
	if err != nil || noJobs {
		if job != 0 {
			windows.CloseHandle(job)
		}
		job = 0 // refused: the program runs without one
	}
	closeJob := func() {
		if job != 0 {
			windows.CloseHandle(job)
		}
	}
	var pi windows.ProcessInformation
	// Suspended until it's in its job, so nothing it starts escapes it.
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_SUSPENDED)
	token, err := programToken()
	if err != nil {
		closeJob()
		return nil, err
	}
	if token != 0 { // without the server's administrator rights
		err = windows.CreateProcessAsUser(token, app, line, nil, nil, false, flags, env, dir, &si.StartupInfo, &pi)
	} else {
		err = windows.CreateProcess(app, line, nil, nil, false, flags, env, dir, &si.StartupInfo, &pi)
	}
	if err != nil {
		closeJob()
		return nil, err
	}
	windows.CloseHandle(pi.Thread)
	if job != 0 {
		if err := windows.AssignProcessToJobObject(job, pi.Process); err != nil {
			// Security software can refuse this even when making the job
			// worked: the program runs without one.
			closeJob()
			job = 0
		}
	}
	thread, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, pi.ThreadId)
	if err == nil {
		windows.ResumeThread(thread)
		windows.CloseHandle(thread)
	}
	p := &conProcess{pid: int(pi.ProcessId), process: pi.Process, job: job}
	jobs.Store(p.pid, job)
	return p, nil
}

// envBlock is a Unicode environment block: NAME=value, each NUL-ended,
// then a NUL. A later NAME replaces an earlier one (as os/exec does).
func envBlock(env []string) (*uint16, error) {
	if env == nil {
		return nil, nil
	}
	seen := map[string]int{}
	var kept []string
	for _, e := range env {
		name, _, ok := strings.Cut(e, "=")
		if !ok || strings.ContainsRune(e, 0) {
			continue
		}
		key := strings.ToUpper(name)
		if i, ok := seen[key]; ok {
			kept[i] = e
			continue
		}
		seen[key] = len(kept)
		kept = append(kept, e)
	}
	var b []uint16
	for _, e := range kept {
		u, err := windows.UTF16FromString(e)
		if err != nil {
			return nil, err
		}
		b = append(b, u...) // ends with its NUL
	}
	b = append(b, 0)
	if len(kept) == 0 {
		b = append(b, 0)
	}
	return &b[0], nil
}

func (c *conPty) Read(b []byte) (int, error)  { return c.out.Read(b) }
func (c *conPty) Write(b []byte) (int, error) { return c.in.Write(b) }

func (c *conPty) Resize(cols, rows, _, _ int) error {
	return windows.ResizePseudoConsole(c.console, windows.Coord{X: int16(cols), Y: int16(rows)})
}

// closeConsole ends the pseudo console: its last output, then the end of
// the output pipe. Until it's closed, the pipe stays open after the
// program exits.
func (c *conPty) closeConsole() {
	// Before Windows 11, closing waits for its output to be read: the
	// reader (or Close's drain) keeps reading meanwhile.
	c.once.Do(func() {
		windows.ClosePseudoConsole(c.console)
		c.in.Close()
	})
}

func (c *conPty) Close() error {
	// Drain what's left, so closing the console doesn't wait on it.
	go io.Copy(io.Discard, c.out)
	c.closeConsole()
	return c.out.Close()
}

// Foreground: Windows has no process groups, so the program at the
// prompt's place is found in the block's job: from the shell down, at
// each step its newest child in the job (started after it: a pid reused
// since isn't its child), to the last.
func (c *conPty) Foreground() (int, error) {
	p := c.proc
	if p == nil {
		return 0, errors.New("no program")
	}
	members, err := p.members()
	if err != nil {
		return 0, err
	}
	cur, curCreated := p.pid, proc.Created(p.pid)
	if !members[cur] {
		return 0, errors.New("the program has exited")
	}
	for depth := 0; depth < 64; depth++ {
		next, nextCreated := 0, int64(0)
		for _, child := range proc.Children(cur) {
			if !members[child] {
				continue
			}
			if t := proc.Created(child); t >= curCreated && t > nextCreated {
				next, nextCreated = child, t
			}
		}
		if next == 0 {
			break
		}
		cur, curCreated = next, nextCreated
	}
	return cur, nil
}

// jobPids: the processes in a job now.
func jobPids(job windows.Handle) (map[int]bool, error) {
	var list struct {
		assigned, inList uint32
		pids             [1024]uintptr
	}
	if err := windows.QueryInformationJobObject(job, windows.JobObjectBasicProcessIdList,
		uintptr(unsafe.Pointer(&list)), uint32(unsafe.Sizeof(list)), nil); err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) {
		return nil, err
	}
	out := make(map[int]bool, list.inList)
	for _, pid := range list.pids[:min(int(list.inList), len(list.pids))] {
		out[int(pid)] = true
	}
	return out, nil
}

// ConsoleModeHelper: the command (atlantis _console-mode) that prints the
// input mode of the console a pid is attached to. ConPTY doesn't show it,
// but a process attached to the pseudo console can read it, as the
// program set it (SetConsoleMode); the server can't attach itself without
// leaving its own console.
var ConsoleModeHelper []string

// InputMode: the pseudo console's input mode, as a PTY's: LINE_INPUT is
// canonical, ECHO_INPUT echo (which Windows applies only with LINE_INPUT:
// PSReadLine's prompt reads keys itself, as readline does), and
// PROCESSED_INPUT signals (Ctrl+C).
func (c *conPty) InputMode() (bool, bool, bool, error) {
	if len(ConsoleModeHelper) == 0 || c.proc == nil {
		return false, false, false, errNoInputMode
	}
	// The program on the console, or if it's gone, another still on it.
	pid := c.proc.pid
	if !processAlive(pid) {
		if fg, err := c.Foreground(); err == nil && fg > 0 {
			pid = fg
		}
	}
	cmd := exec.Command(ConsoleModeHelper[0], append(ConsoleModeHelper[1:], strconv.Itoa(pid))...)
	// No console of its own: it attaches to the block's.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return false, false, false, fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
	}
	mode, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 32)
	if err != nil {
		return false, false, false, err
	}
	line := mode&windows.ENABLE_LINE_INPUT != 0
	return line && mode&windows.ENABLE_ECHO_INPUT != 0, line, mode&windows.ENABLE_PROCESSED_INPUT != 0, nil
}

func (p *conProcess) Pid() int { return p.pid }

func (p *conProcess) Wait() int {
	windows.WaitForSingleObject(p.process, windows.INFINITE)
	var code uint32
	windows.GetExitCodeProcess(p.process, &code)
	jobs.Delete(p.pid)
	// The program is gone: close the console, so its output ends (the
	// reader sees EOF once the last of it is read).
	go p.conn.closeConsole()
	return int(code)
}

func (p *conProcess) Hangup() {
	if p.job != 0 {
		windows.TerminateJobObject(p.job, 1)
		return
	}
	// No job: what it started first, then it (each found now; one that
	// can't be opened or ended stays, as it would under Rex).
	tree := processTree(p.pid)
	for pid := range tree {
		if pid == p.pid {
			continue
		}
		if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid)); err == nil {
			windows.TerminateProcess(h, 1)
			windows.CloseHandle(h)
		}
	}
	windows.TerminateProcess(p.process, 1)
}

var procIsProcessInJob = windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")

// sameSession: pid is alive and in the job of the program leader started
// (without a job, in its tree).
func sameSession(leader, pid int) bool {
	job, ok := jobs.Load(leader)
	if !ok {
		return false
	}
	if job.(windows.Handle) == 0 {
		return processTree(leader)[pid]
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	if ev, _ := windows.WaitForSingleObject(h, 0); ev != uint32(windows.WAIT_TIMEOUT) {
		return false // exited
	}
	var in int32
	r, _, _ := procIsProcessInJob.Call(uintptr(h), uintptr(job.(windows.Handle)), uintptr(unsafe.Pointer(&in)))
	return r != 0 && in != 0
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
