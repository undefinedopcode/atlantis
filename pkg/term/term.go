// Package term runs a terminal block: a program on a PTY whose output feeds a
// Ghostty terminal (libghostty-vt), which holds the screen state that streams
// start from. A Stream is one client's view of the output: a Ghostty snapshot,
// then the live bytes, with Rex metadata (resize, child_exited) in band.
package term

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ghostty "go.mitchellh.com/libghostty"
)

// Options start a terminal.
type Options struct {
	Shell   string   // the login shell, when Command is empty
	Command []string // a program to run instead of a shell
	Cwd     string
	Env     []string // added to the server's environment
	Unset   []string // names taken out of the server's environment
	Cols    int
	Rows    int
	// ResumeToken turns on program resume (OSC 7577): the first process
	// gets it as OSC7577_TOKEN. Empty: reports are ignored.
	ResumeToken string
}

// Event is a terminal block_event: title_changed, pwd_changed, bell,
// desktop_notification, size_changed.
type Event struct {
	Name    string
	Payload map[string]any
}

// Terminal is a running block.
type Terminal struct {
	mu         sync.Mutex
	pty        ptyConn
	proc       ptyProcess
	vt         *ghostty.Terminal
	mouse      *ghostty.MouseEncoder
	in         *writer
	streams    map[*Stream]bool
	cols, rows int
	cellW      int
	cellH      int
	owner      string
	desired    []desiredSize         // each client's last requested size, newest first
	themes     map[string]*themeSpec // each client's last requested theme
	themeSeq   uint64                // themes asked for (themeSpec.seq)
	title      string
	pwd        string
	theme      *Theme
	colors     colorQueryScanner // OSC 10/11/12 queries (colorquery.go)
	exit       *int

	status      map[string]statusRecord
	statusOrder uint64
	reported    bool // an OSC 7501 report since the last full reset
	closed      bool
	pending     []Event

	resumeToken string
	resumeScan  resumeScanner
	kitty       kittyScanner // only readOutput uses it
	resume      map[int]*ResumeRecord
	resumeTime  map[int]int64 // the latest report taken, per pid
	resumeOrder uint64
	clip        []clipWrite // clipboard writes kept (clipboard.go)
	clipID      uint64
	blobs       []clipWrite // results too large for one reply (blob.go)
	blobID      uint64
	prompted    bool      // a shell prompt (OSC 133 A) has been seen
	lastOutput  time.Time // when the program last wrote
	outputDone  chan struct{}

	fgDue  atomic.Bool   // a foreground check is due (process.go)
	io     atomic.Uint64 // output and input seen (IOCount)
	fgPid  int           // the foreground process last seen, and its name
	fgName string
	fgGen  int // process_changed events sent

	// OnEvents gets block events, in order, outside the terminal's lock.
	OnEvents func([]Event)
	// OnExit is called once when the program exits, after its output.
	OnExit func(code int)
	// ProcessName names a pid, for status records' owner (optional).
	ProcessName func(pid int) string
	// restored: where a restored program's screen started (Restore), until
	// something is typed; what a save keeps is above it.
	restored *ghostty.TrackedGridRef
}

// ErrClosed is returned for input to a closed terminal.
var ErrClosed = errors.New("block is closed")

// Start runs a program on a new PTY. Call Run once the callbacks are set.
func Start(o Options) (*Terminal, error) {
	if o.Cols == 0 {
		o.Cols = 80
	}
	if o.Rows == 0 {
		o.Rows = 24
	}
	if o.Cols < 1 || o.Cols > 1000 || o.Rows < 1 || o.Rows > 1000 {
		return nil, fmt.Errorf("terminal dimensions must be between 1 and 1000")
	}
	argv := o.Command
	if len(argv) == 0 {
		shell := o.Shell
		if shell == "" {
			shell = defaultShell
		}
		return start(shellCommand(shell), o)
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(path, argv[1:]...)
	return start(cmd, o)
}

func baseName(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// notInherited: the server's own terminal identity, which isn't a block's:
// the terminal and multiplexer it was started in. A block that inherited
// TMUX would think it ran inside that tmux (Claude Code asks it whether it
// is in control mode, and with a tmux -CC client attached there, turns its
// fullscreen renderer off). Nor its resume token (the spec: never passed on).
var notInherited = []string{"TERM_PROGRAM", "TERM_PROGRAM_VERSION", "TERM_SESSION_ID", resumeEnv,
	"TMUX", "TMUX_PANE", "STY", "WINDOW", "ZELLIJ", "ZELLIJ_SESSION_NAME", "ZELLIJ_PANE_ID",
	"ITERM_SESSION_ID", "KITTY_WINDOW_ID", "KITTY_PID", "WEZTERM_PANE", "WEZTERM_UNIX_SOCKET",
	"KONSOLE_DBUS_SESSION", "KONSOLE_VERSION", "VTE_VERSION", "WT_SESSION", "ALACRITTY_WINDOW_ID"}

func inherited(e string) bool {
	name, _, _ := strings.Cut(e, "=")
	for _, n := range notInherited {
		if name == n {
			return false
		}
	}
	return true
}

// unsets: name is one of those taken out (Windows's names ignore case).
func unsets(unset []string, name string) bool {
	if runtime.GOOS == "windows" {
		return slices.ContainsFunc(unset, func(n string) bool { return strings.EqualFold(n, name) })
	}
	return slices.Contains(unset, name)
}

func start(cmd *exec.Cmd, o Options) (*Terminal, error) {
	cmd.Dir = o.Cwd
	env := []string{}
	for _, e := range os.Environ() {
		if name, _, _ := strings.Cut(e, "="); !inherited(e) || unsets(o.Unset, name) {
			continue
		}
		env = append(env, e)
	}
	// The terminal's own last, as Rex sets them after a block's env.
	env = append(env, o.Env...)
	env = append(env, "TERM=xterm-256color", "COLORTERM=truecolor")
	if runtime.GOOS != "windows" && o.Cwd != "" {
		env = append(env, "PWD="+o.Cwd)
	}
	if o.ResumeToken != "" {
		env = append(env, resumeEnv+"="+o.ResumeToken)
	}
	cmd.Env = env
	t := &Terminal{cols: o.Cols, rows: o.Rows, cellW: 8, cellH: 16, streams: map[*Stream]bool{},
		outputDone: make(chan struct{}), resumeToken: o.ResumeToken, resume: map[int]*ResumeRecord{},
		resumeTime: map[int]int64{}}
	vt, err := ghostty.NewTerminal(
		ghostty.WithSize(uint16(o.Cols), uint16(o.Rows)),
		// Replies to queries (DA, DSR) go back to the program.
		ghostty.WithWritePty(func(_ *ghostty.Terminal, data []byte) { t.in.write(data) }),
		ghostty.WithTitleChanged(func(vt *ghostty.Terminal) {
			t.title, _ = vt.Title()
			t.pending = append(t.pending, Event{"title_changed", t.withOwnerLocked(map[string]any{"title": t.title})})
		}),
		ghostty.WithPwdChanged(func(vt *ghostty.Terminal) {
			t.pwd, _ = vt.Pwd()
			t.pending = append(t.pending, Event{"pwd_changed", t.withOwnerLocked(map[string]any{"pwd": t.pwd})})
		}),
		ghostty.WithProgramStatus(t.onProgramStatus),
		ghostty.WithClipboardWrite(t.onClipboardWrite),
		ghostty.WithSemanticPrompt(t.onSemanticPrompt),
		ghostty.WithProgressReport(t.onProgress),
		ghostty.WithReset(t.onReset),
		ghostty.WithColorScheme(func(*ghostty.Terminal) (ghostty.ColorScheme, bool) { return t.colorScheme() }),
		ghostty.WithBell(func(*ghostty.Terminal) { t.pending = append(t.pending, Event{"bell", map[string]any{}}) }),
		ghostty.WithDesktopNotification(func(_ *ghostty.Terminal, n ghostty.TerminalDesktopNotification) {
			t.pending = append(t.pending, Event{"desktop_notification", map[string]any{"title": n.Title, "body": n.Body}})
		}),
	)
	if err != nil {
		return nil, err
	}
	t.vt = vt
	limit := uint64(kittyStorage)
	if err := vt.SetKittyImageStorageLimit(&limit); err != nil {
		vt.Close()
		return nil, err
	}
	conn, proc, err := startPty(cmd, o.Cols, o.Rows)
	if err != nil {
		vt.Close()
		return nil, err
	}
	t.pty, t.proc = conn, proc
	t.in = newWriter(conn)
	t.in.onWrite = t.pokeForeground
	return t, nil
}

// Run starts reading output and waiting for the program.
func (t *Terminal) Run() {
	go t.readOutput()
	t.pokeForeground() // generation 1, even for a program that never writes
	go func() {
		code := t.proc.Wait()
		<-t.outputDone
		t.mu.Lock()
		t.exit = &code
		for s := range t.streams {
			s.append(marker(s.Nonce, map[string]any{"type": "child_exited", "exit_code": code}))
		}
		t.dropInProgress("exit")
		t.pruneResumeLocked()
		t.flushLocked()
		if t.OnExit != nil {
			t.OnExit(code)
		}
	}()
}

func (t *Terminal) readOutput() {
	defer close(t.outputDone)
	buf := make([]byte, 32<<10)
	for {
		n, err := t.pty.Read(buf)
		if n > 0 {
			// Kitty images named by file or shared memory are read now,
			// outside the lock (kitty.go).
			out, reply := t.kitty.scan(buf[:n])
			t.in.write(reply)
			t.mu.Lock()
			if t.closed {
				t.mu.Unlock()
				return
			}
			t.lastOutput = time.Now()
			if t.resumeToken != "" {
				t.resumeScan.scan(buf[:n], t.onResume)
			}
			t.vtWriteLocked(out)
			for s := range t.streams {
				s.append(out)
			}
			t.pokeForeground()
			t.flushLocked()
		}
		if err != nil {
			return // EIO once the program and its children have gone
		}
	}
}

// flushLocked hands pending events to OnEvents and unlocks.
func (t *Terminal) flushLocked() {
	pending := t.pending
	t.pending = nil
	t.mu.Unlock()
	if len(pending) > 0 && t.OnEvents != nil {
		t.OnEvents(pending)
	}
}

// Close ends the program (SIGHUP to its process group) and every stream.
func (t *Terminal) Close() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	for s := range t.streams {
		s.end(true)
	}
	t.streams = nil
	if t.exit == nil {
		t.proc.Hangup()
	}
	t.in.close()
	t.pty.Close()
	if t.mouse != nil {
		t.mouse.Close()
	}
	t.restored.Close()
	t.vt.Close()
	t.mu.Unlock()
}

// EndStreams ends every stream on the terminal as if it had closed (close
// code 4000: the block is gone), leaving its program running. A block held
// for an undo, or moved to another session, is gone from where its
// streams were opened.
func (t *Terminal) EndStreams() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	for s := range t.streams {
		s.end(true)
	}
	t.streams = map[*Stream]bool{}
}

// Exited reports the exit code, if the program has exited.
func (t *Terminal) Exited() (int, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.exit == nil {
		return 0, false
	}
	return *t.exit, true
}

// Size is the terminal's grid, cell size and owner (the client that sized it).
func (t *Terminal) Size() map[string]any {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sizeLocked()
}

func (t *Terminal) sizeLocked() map[string]any {
	var owner any
	if t.owner != "" {
		owner = t.owner
	}
	desired := []any{}
	for _, d := range t.desired {
		var id any
		if d.client != "" {
			id = d.client
		}
		desired = append(desired, map[string]any{"client_id": id, "columns": d.cols, "rows": d.rows,
			"updated_at": d.at.UTC().Format(time.RFC3339Nano)})
	}
	return map[string]any{"columns": t.cols, "rows": t.rows, "cell_width_px": t.cellW, "cell_height_px": t.cellH,
		"owner": owner, "desired": desired}
}

// desiredSize: the size a client last asked a terminal for (cell sizes 0:
// keep the terminal's).
type desiredSize struct {
	client       string
	cols, rows   int
	cellW, cellH int
	at           time.Time
}

// maxDesired bounds the list: clients that have come and gone drop off it.
const maxDesired = 16

func (t *Terminal) noteDesiredLocked(d desiredSize) {
	t.desired = slices.DeleteFunc(t.desired, func(o desiredSize) bool { return o.client == d.client })
	t.desired = slices.Insert(t.desired, 0, d)
	if len(t.desired) > maxDesired {
		t.desired = t.desired[:maxDesired]
	}
}

// Owner is the client whose size and theme the terminal follows ("" for
// none).
func (t *Terminal) Owner() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.owner
}

// SetOwner gives the terminal an owner ("" for none), and takes the size
// and theme the new owner last asked for, if it asked. Returns whether the
// owner changed.
func (t *Terminal) SetOwner(clientID string) bool {
	t.mu.Lock()
	if t.owner == clientID {
		t.mu.Unlock()
		return false
	}
	t.owner = clientID
	if t.closed {
		t.mu.Unlock()
		return true
	}
	if clientID == "" {
		// No one's: the colours of whoever asked last, as a theme asked
		// for now would apply (the block may have been made by a client
		// that sent none, as the CLI's are).
		if th := t.latestThemeLocked(); th != nil {
			t.applyThemeLocked(th)
		}
		t.flushLocked() // unlocks
		return true
	}
	for _, d := range t.desired {
		if d.client == clientID {
			t.applySizeLocked(d.cols, d.rows, d.cellW, d.cellH)
			break
		}
	}
	if th := t.themes[clientID]; th != nil {
		t.applyThemeLocked(th)
	}
	t.flushLocked() // unlocks
	return true
}

// ForgetClient drops what a client asked for: it has gone.
func (t *Terminal) ForgetClient(clientID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.desired = slices.DeleteFunc(t.desired, func(d desiredSize) bool { return d.client == clientID })
	delete(t.themes, clientID)
}

// Resize asks for a size for a client. It applies at once if the client
// owns the terminal or no client does, and otherwise when the client
// becomes the owner. Streams get a resize marker. Returns whether the size
// changed.
func (t *Terminal) Resize(clientID string, cols, rows, cellW, cellH int) (bool, error) {
	if cols < 1 || cols > 1000 || rows < 1 || rows > 1000 {
		return false, fmt.Errorf("terminal dimensions must be between 1 and 1000")
	}
	if cellW < 0 || cellW > 1000 || cellH < 0 || cellH > 1000 {
		return false, fmt.Errorf("invalid cell dimensions")
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return false, ErrClosed
	}
	t.noteDesiredLocked(desiredSize{clientID, cols, rows, cellW, cellH, time.Now()})
	if t.owner != "" && t.owner != clientID {
		t.mu.Unlock()
		return false, nil
	}
	changed, err := t.applySizeLocked(cols, rows, cellW, cellH)
	t.flushLocked() // unlocks
	return changed, err
}

// applySizeLocked sizes the PTY and the screen (cell sizes 0: keep).
func (t *Terminal) applySizeLocked(cols, rows, cellW, cellH int) (bool, error) {
	if cellW == 0 {
		cellW = t.cellW
	}
	if cellH == 0 {
		cellH = t.cellH
	}
	if cols == t.cols && rows == t.rows && cellW == t.cellW && cellH == t.cellH {
		return false, nil
	}
	if err := t.pty.Resize(cols, rows, cols*cellW, rows*cellH); err != nil {
		return false, err
	}
	if err := t.vt.Resize(uint16(cols), uint16(rows), uint32(cellW), uint32(cellH)); err != nil {
		return false, err
	}
	t.cols, t.rows, t.cellW, t.cellH = cols, rows, cellW, cellH
	for s := range t.streams {
		s.append(t.resizeMarker(s.Nonce))
	}
	t.pending = append(t.pending, Event{"size_changed", t.sizeLocked()})
	return true, nil
}

func (t *Terminal) resizeMarker(nonce uint64) []byte {
	m := map[string]any{"type": "resize", "cols": t.cols, "rows": t.rows, "cell_width_px": t.cellW, "cell_height_px": t.cellH}
	if t.owner != "" {
		m["owner"] = t.owner
	}
	return marker(nonce, m)
}

// marker is Rex metadata in the stream: ESC _ rex1;<nonce>;<json> ESC \.
func marker(nonce uint64, m map[string]any) []byte {
	data, _ := json.Marshal(m)
	return fmt.Appendf(nil, "\x1b_rex1;%d;%s\x1b\\", nonce, data)
}

// Title is the title the program set, and the pwd it reported.
func (t *Terminal) Title() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.title
}

func (t *Terminal) Pwd() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.pwd
}

// Pid is the program's process id.
func (t *Terminal) Pid() int {
	return t.proc.Pid()
}

// Foreground is the PTY's foreground process group.
func (t *Terminal) Foreground() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.foregroundLocked()
}

// foregroundLocked is Foreground with t.mu held.
func (t *Terminal) foregroundLocked() int {
	if t.closed || t.exit != nil {
		return 0
	}
	pgrp, err := t.pty.Foreground()
	if err != nil {
		return 0
	}
	return pgrp
}

// Write sends bytes to the program as typed.
func (t *Terminal) Write(data []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return ErrClosed
	}
	t.typeLocked(data)
	return nil
}

// typeLocked sends what was typed (keys, a paste, write) to the program:
// after it, a restored program's screen is its own.
func (t *Terminal) typeLocked(data []byte) {
	t.restored.Close()
	t.restored = nil
	t.in.write(data)
}

// Inject feeds bytes to the screen as if the program wrote them (clear, reset).
func (t *Terminal) Inject(data []byte) error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return ErrClosed
	}
	t.injectLocked(data)
	t.flushLocked()
	return nil
}

func (t *Terminal) injectLocked(data []byte) {
	t.vt.VTWrite(data)
	for s := range t.streams {
		s.append(data)
	}
}

// Clear is the terminal's clear method, as Rex has it (probed on Rex
// 0.1.0-snapshot.2705, whose terminal is Ghostty's too):
//
//   - on the alternate screen, nothing;
//   - with the cursor at a shell prompt (OSC 133 marks a prompt, and no
//     command has started since), the screen and its history erased and a
//     form feed (^L) typed, so the shell draws its prompt again at the top;
//   - otherwise the lines above the cursor deleted, its line (and the
//     cursor) moved to the top, and the history erased.
func (t *Terminal) Clear() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return ErrClosed
	}
	if s, err := t.vt.ActiveScreen(); err == nil && s == ghostty.ScreenAlternate {
		t.mu.Unlock()
		return nil
	}
	if at, err := t.vt.CursorAtPrompt(); err == nil && at {
		t.injectLocked([]byte("\x1b[2J\x1b[3J"))
		t.in.write([]byte{'\f'})
	} else if y, err := t.vt.CursorY(); err == nil && y > 0 {
		t.injectLocked(fmt.Appendf(nil, "\x1b7\x1b[H\x1b[%dM\x1b8\x1b[%dA\x1b[3J", y, y))
	} else {
		t.injectLocked([]byte("\x1b[3J"))
	}
	t.flushLocked()
	return nil
}

// FormatOptions are format's: trim drops trailing blanks, unwrap joins
// soft-wrapped lines, and Extras (vt only) name the state to include
// beside the screen, as format's extra_* arguments do.
type FormatOptions struct {
	Trim, Unwrap bool
	Extras       map[string]bool
	// BeforePrompt: when the cursor is at a shell prompt (OSC 133), only
	// what is above the prompt's first line; what a restart saves, as a new
	// shell draws its own.
	BeforePrompt bool
}

// formatExtras: format's extra_* arguments, by name without the prefix.
var formatExtras = map[string]ghostty.FormatterExtras{
	"charsets":         ghostty.FormatterExtraCharsets,
	"cursor":           ghostty.FormatterExtraCursor,
	"hyperlink":        ghostty.FormatterExtraHyperlink,
	"keyboard":         ghostty.FormatterExtraKeyboard,
	"kitty_keyboard":   ghostty.FormatterExtraKittyKeyboard,
	"modes":            ghostty.FormatterExtraModes,
	"palette":          ghostty.FormatterExtraPalette,
	"protection":       ghostty.FormatterExtraProtection,
	"pwd":              ghostty.FormatterExtraPwd,
	"scrolling_region": ghostty.FormatterExtraScrollingRegion,
	"style":            ghostty.FormatterExtraStyle,
	"tabstops":         ghostty.FormatterExtraTabstops,
}

// FormatExtra: name (without extra_) is one of format's extras.
func FormatExtra(name string) bool { _, ok := formatExtras[name]; return ok }

// Format renders the screen and scrollback as "text" (the default; "plain"
// is taken too), "vt" (escape sequences) or "html".
func (t *Terminal) Format(format string, o FormatOptions) (string, error) {
	f := ghostty.FormatterFormatPlain
	switch format {
	case "", "text", "plain":
	case "vt":
		f = ghostty.FormatterFormatVT
	case "html":
		f = ghostty.FormatterFormatHTML
	default:
		return "", inputErr("unknown format %q, want \"text\", \"html\", or \"vt\"", format)
	}
	opts := []ghostty.FormatterOption{ghostty.WithFormatterFormat(f), ghostty.WithFormatterTrim(o.Trim),
		ghostty.WithFormatterUnwrap(o.Unwrap)}
	if f == ghostty.FormatterFormatVT {
		// Only what was asked for: a new formatter's default adds the
		// palette, the cursor style and its hyperlink.
		extras := ghostty.FormatterExtrasNone
		for name, on := range o.Extras {
			if on {
				extras |= formatExtras[name]
			}
		}
		opts = append(opts, ghostty.WithFormatterExtras(extras))
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return "", ErrClosed
	}
	if o.BeforePrompt {
		row, ok := t.promptRowLocked()
		if s, err := t.vt.ActiveScreen(); !ok && err == nil && s == ghostty.ScreenPrimary && t.restored != nil && t.restored.HasValue() {
			// Nothing typed since a restore (and no prompt marks): what
			// the restored shell drew is its prompt.
			if p, err := t.restored.Point(ghostty.PointTagScreen); err == nil {
				row, ok = p.Y, true
			}
		}
		if ok {
			if row == 0 {
				return "", nil
			}
			cols, _ := t.vt.Cols()
			start, err := t.vt.GridRef(ghostty.Point{Tag: ghostty.PointTagScreen})
			if err != nil {
				return "", err
			}
			startRef := *start
			end, err := t.vt.GridRef(ghostty.Point{Tag: ghostty.PointTagScreen, X: cols - 1, Y: row - 1})
			if err != nil {
				return "", err
			}
			opts = append(opts, ghostty.WithFormatterSelection(&ghostty.Selection{Start: startRef, End: *end}))
		}
	}
	fm, err := ghostty.NewFormatter(t.vt, opts...)
	if err != nil {
		return "", err
	}
	defer fm.Close()
	return fm.FormatString()
}

// promptRowLocked: with the cursor at a shell prompt on the primary
// screen, the row (counted from the top of the history) where that
// prompt's first line is.
func (t *Terminal) promptRowLocked() (uint32, bool) {
	if s, err := t.vt.ActiveScreen(); err != nil || s == ghostty.ScreenAlternate {
		return 0, false
	}
	if at, err := t.vt.CursorAtPrompt(); err != nil || !at {
		return 0, false
	}
	history, err := t.vt.ScrollbackRows()
	y, err2 := t.vt.CursorY()
	if err != nil || err2 != nil {
		return 0, false
	}
	for row := uint32(history) + uint32(y); ; row-- {
		ref, err := t.vt.GridRef(ghostty.Point{Tag: ghostty.PointTagScreen, Y: row})
		if err != nil {
			return 0, false
		}
		r, err := ref.Row()
		if err != nil {
			return 0, false
		}
		sem, err := r.Semantic()
		switch {
		case err != nil:
			return 0, false
		case sem == ghostty.RowSemanticPromptPrimary:
			return row, true
		case sem != ghostty.RowSemanticPromptContinuation && row != uint32(history)+uint32(y):
			return 0, false // not a prompt's (the cursor's own row may be input only)
		}
		if row == 0 {
			return 0, false
		}
	}
}

// Restore writes a restart's saved text (and its banner) as the program
// would, then scrolls it all into the history, so the program starts on
// a clean screen with the cursor at the top, as on Rex, and the text is a
// scroll away. Before Run. With shell, what the program draws until
// something is typed is taken as its prompt, and not saved (BeforePrompt).
func (t *Terminal) Restore(saved []byte, shell bool) error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return ErrClosed
	}
	t.injectLocked(saved)
	if y, err := t.vt.CursorY(); err == nil && y > 0 {
		rows, _ := t.vt.Rows()
		t.injectLocked(append(fmt.Appendf(nil, "\x1b[%d;1H", rows), append(bytes.Repeat([]byte{'\n'}, int(y)), "\x1b[H"...)...))
	}
	if history, err := t.vt.ScrollbackRows(); err == nil && shell {
		t.restored.Close()
		t.restored, _ = t.vt.TrackGridRef(ghostty.Point{Tag: ghostty.PointTagScreen, Y: uint32(history)})
	}
	t.flushLocked()
	return nil
}
