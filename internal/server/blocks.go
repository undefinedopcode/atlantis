package server

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/pkg/model"
	"github.com/undefinedopcode/atlantis/pkg/proc"
	"github.com/undefinedopcode/atlantis/pkg/term"
)

const (
	terminalCreator = "com.superlogical.terminal"
	shellFlavor     = "com.superlogical.terminal.shell"
)

// factory starts a terminal for each block a layout asks for.
func (s *Server) factory(sessionID string, spec model.BlockSpec) (*model.Block, error) {
	if spec.Flavor == fsFlavor {
		return s.newFSBlock(spec)
	}
	if spec.Flavor == tunnelDial || spec.Flavor == tunnelListen {
		return s.newTunnelBlock(sessionID, model.NewID("block"), spec)
	}
	if spec.Flavor == onboardingFlavor {
		return newOnboardingBlock(model.NewID("block"), spec)
	}
	if spec.Flavor != shellFlavor {
		return nil, bad("unknown block flavor " + spec.Flavor)
	}
	o := spec.Options
	opts := term.Options{Shell: s.opts.Shell}
	if v, ok := o["cwd"].(string); ok && v != "" {
		if !filepath.IsAbs(v) {
			return nil, bad("cwd must be an absolute path")
		}
		opts.Cwd = v
	}
	if opts.Cwd == "" {
		opts.Cwd, _ = os.UserHomeDir()
	}
	if fi, err := os.Stat(opts.Cwd); err != nil || !fi.IsDir() {
		opts.Cwd = "/"
	}
	if v, ok := o["shell"].(string); ok && v != "" && v != "none" {
		if p, err := lookShell(v); err == nil {
			opts.Shell = p
		} else {
			return nil, bad(err.Error())
		}
	}
	if cmd, ok := o["command"].([]any); ok && len(cmd) > 0 {
		for _, a := range cmd {
			str, ok := a.(string)
			if !ok {
				return nil, bad("command must be an array of strings")
			}
			opts.Command = append(opts.Command, str)
		}
	} else if str, ok := o["command"].(string); ok && str != "" {
		opts.Command = []string{opts.Shell, "-c", str}
	}
	te, err := parseTermEnv(o["env"])
	if err != nil {
		return nil, bad("validating shell options: " + err.Error())
	}
	prepend, err := parsePathPrepend(o["path_prepend"])
	if err != nil {
		return nil, bad("validating shell options: " + err.Error())
	}
	opts.Env, opts.Unset = te.apply(prepend)
	if size, ok := o["size"].(map[string]any); ok {
		c, _ := size["columns"].(float64)
		r, _ := size["rows"].(float64)
		opts.Cols, opts.Rows = int(c), int(r)
	}
	b := &model.Block{ID: model.NewID("block"), Label: spec.Label, Flavor: spec.Flavor, Creator: terminalCreator}
	if b.Label == "" {
		b.Label = "shell"
	}
	// Exit policy: the block closes when its program ends, unless that is a
	// failure within the quick-exit threshold, kept so it can be read.
	closeOnExit, quick := true, 250*time.Millisecond
	if policy, ok := o["exit"].(map[string]any); ok {
		if v, ok := policy["on_completion"].(bool); ok {
			closeOnExit = v
		}
		if v, ok := policy["quick_exit_threshold_ms"].(float64); ok && v >= 0 {
			quick = time.Duration(v) * time.Millisecond
		}
	}
	if err := s.startTerminal(sessionID, b, opts, closeOnExit, quick, nil); err != nil {
		return nil, err
	}
	if len(te) > 0 {
		s.envs[b.ID] = te // path_prepend isn't kept, as on Rex
	}
	// initial_input (as Rex has it): typed, exactly as given, once the
	// program is ready for input (a prompt, or output gone quiet).
	if in, ok := o["initial_input"].(string); ok && in != "" {
		if t := termOf(b); t != nil {
			t.WhenReady(5*time.Second, 400*time.Millisecond, func() { t.Write([]byte(in)) })
		}
	}
	return b, nil
}

// startTerminal runs a block's terminal. prelude is shown before the
// program's first output (a restored block's scrollback).
func (s *Server) startTerminal(sessionID string, b *model.Block, opts term.Options, closeOnExit bool, quick time.Duration, prelude []byte) error {
	// BROWSER first, then the caller's variables (a resumed program's kept
	// ones), then the block's own, which win.
	var env []string
	if s.opts.Browser != "" && !setsVar(opts, "BROWSER") {
		env = append(env, "BROWSER="+s.opts.Browser)
	}
	// Its own SSH agent link, leading to the session's agent (agent.go).
	if !setsVar(opts, "SSH_AUTH_SOCK") {
		if link := s.terminalAgent(sessionID, b.ID); link != "" {
			env = append(env, "SSH_AUTH_SOCK="+link)
		}
	}
	opts.Env = append(append(env, opts.Env...), "REX_SESSION="+sessionID, "REX_BLOCK="+b.ID)
	if binDir != "" {
		opts.Env = append(opts.Env, "REX_BIN_DIR="+binDir)
	}
	if s.opts.Endpoint != "" {
		opts.Env = append(opts.Env, "REX_SERVER="+s.opts.Endpoint)
	}
	if s.opts.ProgramResume {
		opts.ResumeToken = term.NewResumeToken()
	}
	started := time.Now()
	t, err := term.Start(opts)
	if err != nil {
		var ie *term.InputError
		if errors.As(err, &ie) || strings.Contains(err.Error(), "dimensions") {
			return bad(err.Error())
		}
		return err
	}
	if len(prelude) > 0 {
		// A shell's first screen is its prompt; a resumed program's is its own.
		t.Restore(prelude, len(opts.Command) == 0)
	}
	s.shells[b.ID] = opts.Shell
	b.Impl = t
	t.ProcessName = processName
	t.OnEvents = func(events []term.Event) {
		s.pump.later(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if v := s.sessionOf(b.ID); v != nil {
				for _, e := range events {
					name, payload := e.Name, any(e.Payload)
					switch name {
					case "program_resume_changed", "program_resume_removed":
						name, payload = "program_resume_changed", s.resumeEvent(t, e)
					case "process_changed":
						payload = processChanged(t, e)
					}
					s.sessionEventLocked(v.ID, "block_event", object{"block_id": b.ID, "creator_name": terminalCreator,
						"name": name, "payload": payload})
				}
			}
		})
	}
	t.OnExit = func(code int) {
		keep := !closeOnExit || code != 0 && time.Since(started) <= quick
		s.pump.later(func() { s.blockExited(b.ID, code, keep) })
	}
	t.Run()
	return nil
}

func lookShell(name string) (string, error) {
	if filepath.IsAbs(name) {
		return name, nil
	}
	for _, dir := range []string{"/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"} {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("shell %q not found", name)
}

func termOf(b *model.Block) *term.Terminal {
	t, _ := b.Impl.(*term.Terminal)
	return t
}

func closeImpl(b *model.Block) {
	if t := termOf(b); t != nil {
		t.Close()
		terminalAgentGone(b.ID)
	}
	if t := tunnelOf(b); t != nil {
		t.close()
	}
}

// blockExited: the program has ended. Unless kept, its block goes, and with
// it any window left empty. A session left with no blocks stays, as Rex
// keeps it, until session.destroy.
func (s *Server) blockExited(blockID string, code int, keep bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	v := s.sessionOf(blockID)
	if v == nil {
		s.heldExitedLocked(blockID) // held for an undo, if anywhere
		return
	}
	s.sessionEventLocked(v.ID, "block_event", object{"block_id": blockID, "creator_name": terminalCreator,
		"name": "child_exited", "payload": object{"exit_code": code}})
	if keep {
		return
	}
	s.closeBlocksLocked(v, []string{blockID})
	v.RemoveBlock(blockID)
	s.afterRemovalLocked(v)
	s.blocksClosedLocked(v.ID, []string{blockID})
}

// afterRemovalLocked announces a session's change. One left with no blocks
// lives on, windowless, as Rex keeps it: only session.destroy ends a session.
func (s *Server) afterRemovalLocked(v *model.Session) {
	s.changedLocked(v)
}

// closeBlocksLocked ends blocks' programs. The model is the caller's to
// update, and block_closed its to send (blocksClosedLocked): after the view
// change, as Rex sends it, but for close_layer's, before.
func (s *Server) closeBlocksLocked(v *model.Session, ids []string) {
	for _, id := range ids {
		if b := v.Blocks[id]; b != nil {
			closeImpl(b)
		}
	}
}

func (s *Server) sessionOf(blockID string) *model.Session {
	for _, v := range s.sessions {
		if v.Blocks[blockID] != nil {
			return v
		}
	}
	return nil
}

func termErrorCode(err error) (string, string) {
	var ie *term.InputError
	switch {
	case errors.As(err, &ie):
		return "bad_request", err.Error()
	case errors.Is(err, term.ErrClosed):
		return "not_found", err.Error()
	}
	return "internal", err.Error()
}

// terminalMethod runs a com.superlogical.terminal method on a block.
func (s *Server) terminalMethod(c *client, v *model.Session, b *model.Block, method string, args object) (any, error) {
	t := termOf(b)
	if t == nil {
		return nil, &apiError{"method_not_found", "block has no terminal methods"}
	}
	switch method {
	case "resize":
		cols, rows := intArg(args, "columns"), intArg(args, "rows")
		if cols == 0 && rows == 0 { // the metadata spelling
			cols, rows = intArg(args, "cols"), intArg(args, "rows")
		}
		// Kept for when the caller owns the block, unless it does or no
		// one does.
		if _, err := t.Resize(c.id, cols, rows, intArg(args, "cell_width_px"), intArg(args, "cell_height_px")); err != nil {
			if errors.Is(err, term.ErrClosed) {
				return nil, err
			}
			return nil, bad(err.Error())
		}
		return object{}, nil
	case "size":
		return t.Size(), nil
	case "ports":
		// API revision 15 (ports.go): "unsupported" where ports can't be
		// listed (only Linux's are, so far).
		return s.portsLocked(b.ID, t), nil
	case "write":
		data, _ := args["data"].(string)
		return object{"bytes_written": len(data)}, t.Write([]byte(data))
	case "title":
		out := object{"title": t.Title()}
		if p := t.Foreground(); p > 0 {
			out["owner"] = object{"pid": p, "name": proc.Name(p)}
		}
		return out, nil
	case "pwd":
		pwd := t.Pwd()
		if pwd == "" {
			return object{}, nil
		}
		if !strings.Contains(pwd, "://") {
			host, _ := os.Hostname()
			pwd = (&url.URL{Scheme: "file", Host: host, Path: pwd}).String()
		}
		return object{"pwd": pwd}, nil
	case "process":
		return processInfo(t), nil
	case "format":
		return formatMethod(t, args)
	case "blob_read":
		id, offset, maxBytes, err := chunkArgs(args)
		if err != nil {
			return nil, err
		}
		out, err := t.BlobRead(id, offset, maxBytes)
		return out, chunkError(err)
	case "modes":
		return t.Modes()
	case "input_mode":
		return t.InputMode()
	case "set_theme":
		return object{}, t.SetTheme(c.id, args)
	case "program_status":
		return t.ProgramStatus(), nil
	case "clipboard_read":
		id, offset, maxBytes, err := chunkArgs(args)
		if err != nil {
			return nil, err
		}
		out, err := t.ClipboardRead(id, offset, maxBytes)
		return out, chunkError(err)
	case "list_dir":
		return listDir(t, args)
	case "program_resume_records":
		return object{"records": s.resumeRecords(t, c.revision, true)}, nil
	case "program_resume": // atlantis's name before Rex named it
		return object{"records": t.ResumeRecords()}, nil
	case "clear":
		return object{}, t.Clear()
	case "reset":
		return object{}, t.Inject([]byte("\x1bc"))
	case "upload_begin":
		return s.uploadBeginLocked(c, v, b, args)
	case "download_begin":
		return s.downloadBeginLocked(c, v, b, args)
	}
	return nil, &apiError{"method_not_found", "terminal method not implemented: " + method}
}

// chunkArgs: clipboard_read's and blob_read's id, offset and max_bytes.
func chunkArgs(args object) (uint64, int, int, error) {
	for _, k := range []string{"id", "offset", "max_bytes"} {
		if v, ok := args[k]; ok {
			if f, isNum := v.(float64); !isNum || f != float64(int64(f)) {
				return 0, 0, 0, bad(k + " must be an integer")
			}
		}
	}
	id, _ := args["id"].(float64)
	if id < 0 {
		return 0, 0, 0, bad("id must not be negative")
	}
	return uint64(id), intArg(args, "offset"), intArg(args, "max_bytes"), nil
}

func chunkError(err error) error {
	var ce *term.ClipboardError
	if errors.As(err, &ce) {
		if ce.NotFound {
			return missing(ce.Msg)
		}
		return bad(ce.Msg)
	}
	return err
}

// formatMethod is format. With max_bytes, a reply that would be longer
// holds the first part, and the rest is kept for blob_read; without it,
// output too large for one reply fails with too_large.
func formatMethod(t *term.Terminal, args object) (any, error) {
	o := term.FormatOptions{Extras: map[string]bool{}}
	for k, v := range args {
		switch {
		case k == "format" || k == "max_bytes":
		case k == "trim" || k == "unwrap" || strings.HasPrefix(k, "extra_") && term.FormatExtra(k[len("extra_"):]):
			on, ok := v.(bool)
			if !ok {
				return nil, bad(k + " must be a boolean")
			}
			switch k {
			case "trim":
				o.Trim = on
			case "unwrap":
				o.Unwrap = on
			default:
				o.Extras[k[len("extra_"):]] = on
			}
		default:
			return nil, bad("unknown argument " + k)
		}
	}
	maxBytes := 0
	if v, ok := args["max_bytes"]; ok {
		f, isNum := v.(float64)
		if !isNum || f != float64(int64(f)) || f < 0 {
			return nil, bad("max_bytes must be a non-negative integer")
		}
		maxBytes = min(int(f), term.MaxChunk)
	}
	content, err := t.Format(str(args, "format"), o)
	if err != nil {
		return nil, err
	}
	if maxBytes == 0 {
		if !term.FitsJSON(content, term.MaxChunk) {
			return nil, &apiError{"too_large", fmt.Sprintf("the output (%d bytes) is too large for one reply; set max_bytes and read the rest with blob_read", len(content))}
		}
		return object{"content": content}, nil
	}
	out := object{}
	if len(content) > 0 {
		out["total"] = len(content)
	}
	if term.FitsJSON(content, maxBytes) {
		out["content"], out["eof"] = content, true
		return out, nil
	}
	n := term.JSONPrefix(content, maxBytes)
	out["content"], out["id"] = content[:n], t.KeepBlob(content)
	return out, nil
}

// resumeRecords is program_resume_records: the terminal's records, newest
// first, as Rex describes them. The newest is the one a restart resumes
// (when program resume is on and a rule trusts it, see package resume).
// A trusted record's command is the one a restart runs, which the server
// builds from the rule; from API revision 25 reported_command is the
// report's, when that differs. Events (commands false) leave both out: a
// command can hold a secret, and every listener gets the event.
func (s *Server) resumeRecords(t *term.Terminal, revision int, commands bool) []any {
	out := []any{}
	chosen := false
	for _, r := range t.ResumeRecords() {
		program := ""
		if len(r.Argv) > 0 {
			program = filepath.Base(r.Argv[0])
		}
		detected := r.Source == "detected"
		v, cwd := s.resumeVerdict(t, r)
		if detected {
			// A detected record is under its rule's name for the program;
			// one the rules no longer name is about to go.
			if v.Rule == "" {
				continue
			}
			if rule := s.resumeRules.Load().Rule(v.Rule); rule != nil {
				program = filepath.Base(rule.Program())
			}
		}
		rec := object{"owner": object{"pid": r.Pid, "name": proc.Name(r.Pid)}, "program": program,
			"reported_at": time.Unix(r.Time, 0).UTC().Format(time.RFC3339)}
		// The report's directory, else the owner's (as Rex lists it, and
		// as a save keeps it).
		if cwd != "" {
			rec["cwd"] = cwd
		}
		if detected && (revision >= 27 || !commands) {
			rec["source"] = "detected"
		}
		// The newest, but never a detected program no rule trusts.
		if !chosen && (!detected || v.Trusted) {
			rec["chosen"], chosen = true, true
		}
		if v.Trusted {
			rec["trusted"] = true
			rec["rule"] = v.Rule
		} else if v.Reason != "" {
			rec["untrusted_reason"] = v.Reason
		}
		if commands {
			command := r.Argv
			switch {
			case v.Trusted:
				command = v.Command
				if !detected && revision >= 25 && !slices.Equal(v.Command, r.Argv) {
					rec["reported_command"] = strs(r.Argv)
				}
			case detected:
				command = []string{program} // the rest can hold a secret
			}
			rec["command"] = strs(command)
			// From revision 31, the variables a restart would set (a
			// value can hold a secret, so events leave them out too).
			if revision >= 31 {
				if env := s.resumeEnv(v, r.Pid); len(env) > 0 {
					rec["env"] = strs(env)
				}
			}
		}
		out = append(out, rec)
	}
	return out
}

// resumeEvent is Rex's program_resume_changed for a change the terminal
// reports: the whole list (without commands), and why.
func (s *Server) resumeEvent(t *term.Terminal, e term.Event) object {
	reason := "report"
	if r, _ := e.Payload["reason"].(string); r != "" && e.Name == "program_resume_changed" {
		reason = r // detected
	}
	if e.Name == "program_resume_removed" {
		reason, _ = e.Payload["reason"].(string)
		if reason == "exited" {
			reason = "owner_exited"
		}
	}
	return object{"records": s.resumeRecords(t, 0, false), "reason": reason}
}

// resumeVerdicts: each record's verdict and command, to tell whether a
// reload changed any (program_resume_changed, rules_changed).
func (s *Server) resumeVerdicts(t *term.Terminal) string {
	var b strings.Builder
	for _, r := range t.ResumeRecords() {
		v, _ := s.resumeVerdict(t, r)
		fmt.Fprintf(&b, "%d %v %s %s %q\n", r.Pid, v.Trusted, v.Rule, v.Reason, v.Command)
	}
	return b.String()
}

func strs(ss []string) []any {
	out := make([]any, len(ss))
	for i, x := range ss {
		out[i] = x
	}
	return out
}

func intArg(o object, k string) int {
	f, _ := o[k].(float64)
	return int(f)
}

// describeProcess: a process as Rex describes one, or nil if it can't be
// read. Only argv0 of its arguments, as Rex gives: the rest can hold
// secrets. name is the executable's file name when its path can be read
// (Rex: "python3.14", not a 15-byte comm), else the system's name.
// processName names a process as Rex does: its executable's file name
// (python3.14), or the system's name when the path can't be read.
func processName(pid int) string {
	if exe := proc.Exe(pid); exe != "" {
		return filepath.Base(exe)
	}
	return proc.Name(pid)
}

func describeProcess(pid int) object {
	uid, name := proc.UID(pid), proc.Name(pid)
	if uid < 0 || name == "" {
		return nil
	}
	o := object{"pid": pid, "user_id": uid, "name": name}
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		o["user"] = u.Username
	}
	cwd := proc.Cwd(pid)
	if cwd != "" {
		o["cwd"] = cwd
	}
	argv := proc.Argv(pid)
	if len(argv) > 0 {
		o["argv0"] = argv[0]
		if len(argv[0]) > 256 {
			o["argv0"] = argv[0][:256]
		}
	}
	if exe := proc.Exe(pid); exe != "" {
		o["path"] = exe
		o["name"] = filepath.Base(exe)
		if len(argv) > 0 {
			if p := invokedPath(pid, argv[0], cwd, exe); p != "" {
				o["invoked_path"] = p
			}
		}
		if sc := scriptOf(filepath.Base(exe), argv, cwd); sc != "" {
			o["script"] = sc
		}
	}
	return o
}

// invokedPath: the path a program was started through, before symlinks
// were resolved, as Rex gives it: argv0 (a login shell's "-" taken off),
// made absolute against cwd if it names a path, else found on the
// process's own PATH; and only when it leads to the executable itself.
func invokedPath(pid int, argv0, cwd, exe string) string {
	a := strings.TrimPrefix(argv0, "-")
	if a == "" {
		return ""
	}
	want, err := os.Stat(exe)
	if err != nil {
		return ""
	}
	same := func(p string) bool {
		fi, err := os.Stat(p)
		return err == nil && os.SameFile(fi, want)
	}
	if strings.Contains(a, "/") {
		if !filepath.IsAbs(a) {
			if cwd == "" {
				return ""
			}
			a = filepath.Join(cwd, a)
		}
		if a = filepath.Clean(a); same(a) {
			return a
		}
		return ""
	}
	// The first on PATH is the one a shell would have run.
	for _, dir := range filepath.SplitList(proc.Env(pid, "PATH")) {
		if !filepath.IsAbs(dir) {
			continue
		}
		p := filepath.Join(dir, a)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			if os.SameFile(fi, want) {
				return p
			}
			return ""
		}
	}
	return ""
}

// scriptOf: for an interpreter (python, node, perl, ruby: Rex names no
// script for shells or lua), the script it runs, as Rex finds it: the first
// argument that isn't an option (everything after --), made absolute
// against cwd without resolving symlinks, if it is a file. -m, -c and the
// like name none.
func scriptOf(name string, argv []string, cwd string) string {
	interpreter := false
	for _, p := range []string{"python", "node", "perl", "ruby"} {
		if strings.HasPrefix(name, p) {
			interpreter = true
		}
	}
	if !interpreter {
		return ""
	}
	cand := ""
	for i := 1; i < len(argv); i++ {
		if argv[i] == "--" {
			if i+1 < len(argv) {
				cand = argv[i+1]
			}
			break
		}
		if !strings.HasPrefix(argv[i], "-") {
			cand = argv[i]
			break
		}
	}
	if cand == "" {
		return ""
	}
	if !filepath.IsAbs(cand) {
		if cwd == "" {
			return ""
		}
		cand = filepath.Join(cwd, cand)
	}
	cand = filepath.Clean(cand)
	if fi, err := os.Stat(cand); err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	return cand
}

// maxAncestors: Rex leaves the ancestors out when there are more.
const maxAncestors = 16

// describeForeground: the foreground process fg and the processes between
// it and the terminal's program root, nearest first, ending with root.
// ancestors is nil (left out) when fg is root or can't be read, when there
// are more than maxAncestors, or when one of them has gone.
func describeForeground(fg, root int) (foreground object, ancestors []any) {
	if fg <= 0 {
		return nil, nil
	}
	foreground = describeProcess(fg)
	if foreground == nil || fg == root {
		return foreground, nil
	}
	for p := proc.Parent(fg); p > 1; p = proc.Parent(p) {
		d := describeProcess(p)
		if d == nil || len(ancestors) == maxAncestors {
			return foreground, nil // one has gone, or too many
		}
		ancestors = append(ancestors, d)
		if p == root {
			return foreground, ancestors
		}
	}
	return foreground, nil // root isn't above it
}

// processChanged: terminal.process_changed's payload for the foreground
// pid the terminal saw (term/process.go). foreground is null when there is
// none or it can't be read, as after the program exits.
func processChanged(t *term.Terminal, e term.Event) object {
	pid, _ := e.Payload["pid"].(int)
	fg, ancestors := describeForeground(pid, t.Pid())
	out := object{"generation": e.Payload["generation"], "foreground": nil}
	if fg != nil {
		out["foreground"] = fg
	}
	if ancestors != nil {
		out["ancestors"] = ancestors
	}
	return out
}

// processInfo describes the PTY's foreground process (pkg/proc: Linux
// and macOS; elsewhere just pids).
func processInfo(t *term.Terminal) object {
	// last_exit is null while the program runs.
	out := object{"ancestors": []any{}, "last_exit": nil}
	if home, err := os.UserHomeDir(); err == nil {
		out["home"] = home
	}
	if p := t.Pid(); p > 0 {
		if d := describeProcess(p); d != nil {
			out["child"] = d
		}
	}
	fg := t.ObserveForeground() // a look, as for process_changed
	if fg <= 0 {
		fg = t.Pid()
	}
	if d, ancestors := describeForeground(fg, t.Pid()); d != nil {
		out["foreground"] = d
		if ancestors != nil {
			out["ancestors"] = ancestors
		}
	}
	if code, ok := t.Exited(); ok {
		exit := object{"exit_code": code}
		switch {
		case code < 0:
			exit["error"] = "ended by a signal"
		case code > 0:
			exit["error"] = fmt.Sprintf("exit status %d", code)
		}
		out["last_exit"] = exit
	}
	return out
}

// terminalAPI: the methods and events a terminal block has, for
// block_creator.list. Rex requires the list; atlantis gives each method's
// name with open schemas, and each event's name.
func terminalAPI() object {
	methods := object{}
	for _, m := range []string{"resize", "size", "ports", "write", "title", "pwd", "process", "format", "set_theme",
		"program_status", "clipboard_read", "list_dir", "program_resume_records", "clear", "reset", "upload_begin",
		"download_begin", "blob_read", "modes", "input_mode"} {
		methods[m] = object{"input_schema": object{"type": "object"}, "output_schema": object{"type": "object"}}
	}
	events := object{}
	for _, e := range []string{"bell", "child_exited", "clipboard_written", "desktop_notification",
		"ports_changed", "process_changed", "program_resume_changed", "program_status_changed", "program_status_removed", "progress_report",
		"pwd_changed", "size_changed", "title_changed"} {
		events[e] = object{}
	}
	return object{"methods": methods, "events": events}
}

// binDir is where the atlantis command is, as Rex gives REX_BIN_DIR, so a
// program in a terminal finds the command for its own server, not one an
// older PATH or the server's own environment names ("" if unknown).
var binDir = func() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	return filepath.Dir(exe)
}()
