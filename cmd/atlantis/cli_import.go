package main

// atlantis import tmux: a tmux session rebuilt as an atlantis session.
//
// Its windows come over in order, the active one active, each with the same
// splits in the same proportions, every pane in its working directory. On
// this host, each pane's scrollback is shown again (with its colours): the
// block starts by printing what tmux had (capture-pane), then the user's
// shell. Programs can't move (tmux owns them), so a pane that was running
// one gets a shell and a note; with --kill, Claude Code is resumed instead,
// when its session hook kept a record for that pane (claude_records.go) and
// the resume rules trust it, once the tmux session (and that claude) has
// ended.
//
// Only the server's own API is used, so it works with Rex's server too.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/undefinedopcode/atlantis/internal/config"
	"github.com/undefinedopcode/atlantis/internal/resume"
	"github.com/undefinedopcode/atlantis/internal/tmuximport"
)

// shells: programs a pane runs that are just its shell.
var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "fish": true, "dash": true, "ksh": true,
	"mksh": true, "tcsh": true, "csh": true, "nu": true, "elvish": true, "xonsh": true, "login": true}

// showThenShell: a block's program that prints a file (the pane's
// scrollback), removes it, and becomes the user's login shell.
const showThenShell = `cat -- "$1"; rm -f -- "$1"; exec "${SHELL:-/bin/sh}" -l`

func cmdImport(c *cli, args []string) error {
	fs := c.flags("tmux [SESSION] [flags]")
	socketName := fs.String("L", "", "the tmux server's socket name (tmux -L)")
	socketPath := fs.String("tmux-socket", "", "the tmux server's socket path (tmux -S)")
	label := fs.String("label", "", "the new session's label (default: the tmux session's name)")
	kill := fs.Bool("kill", false, "end the tmux session once it is imported, and resume Claude Code in its panes")
	dryRun := fs.Bool("dry-run", false, "print the session.create request; change nothing")
	asJSON := fs.Bool("json", false, "as JSON")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) == 0 || words[0] != "tmux" {
		return usageError{"import what? only tmux: import tmux [SESSION]"}
	}
	if len(words) > 2 {
		return usageError{"one tmux session"}
	}
	if *socketName != "" && *socketPath != "" {
		return usageError{"-L or --tmux-socket, not both"}
	}
	tm := tmuximport.Tmux{}
	switch {
	case *socketName != "":
		tm.Args = []string{"-L", *socketName}
	case *socketPath != "":
		tm.Args = []string{"-S", *socketPath}
	}

	// The session: the one named, else the only one.
	sessions, err := tm.Sessions()
	if err != nil {
		return err
	}
	var name string
	if len(words) == 2 {
		name = words[1]
		found := false
		for _, s := range sessions {
			found = found || s == name
		}
		if !found {
			return fmt.Errorf("tmux has no session %q (it has: %s)", name, strings.Join(sessions, ", "))
		}
	} else if len(sessions) == 1 {
		name = sessions[0]
	} else {
		return usageError{"which tmux session? " + strings.Join(sessions, ", ")}
	}

	windows, err := tm.Windows(name)
	if err != nil {
		return err
	}
	panes, err := tm.Panes(name)
	if err != nil {
		return err
	}
	local := serverIsLocal(c.server)
	plan := &importPlan{c: c, tm: tm, panes: panes, local: local && !*dryRun, resume: *kill}
	if plan.local {
		dir := filepath.Join(defaultStateDir(), "import")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		plan.dir = dir
		if plan.resume {
			plan.rules = config.Load(config.DefaultPath(), func(string, ...any) {}).Resume
		}
	}
	var specs []any
	active := -1
	for i, w := range windows {
		plan.window = w.Name
		layout := w.Layout.Rex(plan.block)
		if plan.err != nil {
			plan.cleanup()
			return plan.err
		}
		specs = append(specs, object{"window_label": w.Name, "layout": layout})
		if w.Active {
			active = i
		}
	}
	if !local {
		plan.note("the server isn't on this host: no scrollback, and no programs resumed")
	}
	payload := object{"label": name, "initial_windows": specs}
	if *label != "" {
		payload["label"] = *label
	}
	if *dryRun {
		out, _ := json.MarshalIndent(payload, "", "  ")
		fmt.Fprintln(c.out, string(out))
		plan.printNotes()
		return nil
	}

	conn, err := c.connect(true)
	if err != nil {
		plan.cleanup()
		return err
	}
	defer conn.Close()
	r, err := c.call(conn, "session.create", payload)
	if err != nil {
		plan.cleanup()
		return err
	}
	sid := str(r, "session_id")
	// Rex makes the last window active; tmux's active one is.
	if created, _ := r["initial_windows"].([]any); active >= 0 && active < len(created)-1 {
		if _, err := c.call(conn, "session.attach", object{"session_id": sid}); err == nil {
			c.call(conn, "session.focus_window", object{"session_id": sid,
				"window_id": str(asObject(created[active]), "window_id")})
		}
	}
	if *kill {
		if err := tm.Kill(name); err != nil {
			plan.note("couldn't end the tmux session: " + err.Error())
		}
	}
	if *asJSON {
		r["notes"] = plan.notes
		return c.printJSON(r)
	}
	// Rex's reply names only the session; the label is the one asked for.
	fmt.Fprintf(c.out, "%s\t%s\n", shortID(sid), str(payload, "label"))
	plan.printNotes()
	return nil
}

// importPlan builds each pane's block.
type importPlan struct {
	c      *cli
	tm     tmuximport.Tmux
	panes  map[string]tmuximport.Pane
	local  bool   // the server is on this host: scrollback and resumes
	dir    string // where the scrollback and resume files go
	resume bool   // --kill: resume Claude Code
	rules  *resume.Rules
	window string
	files  []string // written so far, for cleaning up on failure
	notes  []string
	err    error
}

func (p *importPlan) note(s string) { p.notes = append(p.notes, s) }

func (p *importPlan) printNotes() {
	for _, n := range p.notes {
		fmt.Fprintln(p.c.err, "atlantis: "+n)
	}
}

func (p *importPlan) cleanup() {
	for _, f := range p.files {
		os.Remove(f)
	}
}

// file writes data to a new file only the user can read.
func (p *importPlan) file(pattern string, data []byte) (string, error) {
	f, err := os.CreateTemp(p.dir, pattern)
	if err != nil {
		return "", err
	}
	p.files = append(p.files, f.Name())
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return f.Name(), err
}

func (p *importPlan) block(id string) map[string]any {
	pane, ok := p.panes[id]
	options := object{}
	block := object{"flavor": shellFlavorName, "options": options}
	if !ok {
		return block
	}
	where := fmt.Sprintf("window %q, pane %s", p.window, id)
	if pane.Cwd != "" {
		options["cwd"] = pane.Cwd
	}
	if !p.local || p.err != nil {
		if prog := strings.TrimPrefix(pane.Command, "-"); prog != "" && !shells[prog] {
			p.note(fmt.Sprintf("%s: %s isn't restarted", where, prog))
		}
		return block
	}
	if data, err := p.tm.Capture(id); err != nil {
		p.note(fmt.Sprintf("%s: no scrollback: %v", where, err))
	} else if len(data) > 0 {
		dump, err := p.file("scrollback-*.vt", data)
		if err != nil {
			p.err = err
			return block
		}
		options["shell"] = "none"
		options["command"] = []any{"/bin/sh", "-c", showThenShell, "sh", dump}
	}
	if prog := strings.TrimPrefix(pane.Command, "-"); prog != "" && !shells[prog] {
		if in, why := p.resumeInput(pane); in != "" {
			options["initial_input"] = in
			p.note(fmt.Sprintf("%s: resuming %s", where, prog))
		} else {
			p.note(fmt.Sprintf("%s: %s isn't restarted: %s", where, prog, why))
		}
	}
	return block
}

// resumeInput: what to type in the pane's new shell to resume its program
// (Claude Code's helper line), or why not.
func (p *importPlan) resumeInput(pane tmuximport.Pane) (string, string) {
	rec, why := claudeRecordFor(pane.TTY)
	if rec == nil {
		if why != "" && strings.HasPrefix(why, "no record") {
			return "", "only Claude Code is resumed, with its session hook's record"
		}
		return "", why
	}
	if !p.resume {
		return "", "it's still running there; --kill moves it (or run " + strings.Join(rec.Argv, " ") + ")"
	}
	cwd := rec.Cwd
	if cwd == "" {
		cwd = pane.Cwd
	}
	v := p.rules.Check(rec.Argv, cwd, resume.Live(rec.Pid, pane.Pid))
	if !v.Trusted {
		return "", "the resume rules don't trust it (" + v.Reason + ")"
	}
	helper := resumeHelperArgv()
	if helper == nil {
		return "", "can't find this program for its resume helper"
	}
	data, _ := json.Marshal(map[string]any{"argv": v.Command, "cwd": cwd, "after_pid": rec.Pid})
	file, err := p.file("resume-*.json", data)
	if err != nil {
		return "", err.Error()
	}
	words := append(append([]string{}, helper...), file)
	for i, w := range words {
		words[i] = shQuote(w)
	}
	// A leading space keeps it out of history, in shells that do that.
	return " " + strings.Join(words, " ") + "\r", ""
}

const shellFlavorName = "com.superlogical.terminal.shell"

// shQuote quotes a word for a POSIX shell.
func shQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+:=@%,", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// serverIsLocal: the server -S names is on this host (its Unix socket by
// default, or loopback).
func serverIsLocal(server string) bool {
	if server == "" || strings.HasPrefix(server, "unix:") || strings.HasPrefix(server, "/") {
		return true
	}
	u, err := url.Parse(server)
	if err != nil || u.Host == "" {
		u, err = url.Parse("http://" + server)
		if err != nil {
			return false
		}
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}
