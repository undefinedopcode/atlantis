package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The agent guide: a skill for coding agents (Claude Code, Codex, OpenCode,
// Pi), and for Claude Code a SessionStart hook saying where the agent is.

//go:embed skill_guide.md
var skillGuide string

const (
	skillVersion = "2"
	skillMarker  = "installed by atlantis skill setup"
	skillName    = "atlantis"
)

// agentInfo: where an agent keeps its skills (and settings, for a hook).
type agentInfo struct {
	name, title string
	skills      string // the skills directory
	settings    string // Claude Code's settings.json, for the hook; "" none
	found       bool
}

func home() string { h, _ := os.UserHomeDir(); return h }

func dirExists(p string) bool { fi, err := os.Stat(p); return err == nil && fi.IsDir() }

// agents: the agents known, for the account or (project) a repository.
func agents(project string) []agentInfo {
	h := home()
	claude := os.Getenv("CLAUDE_CONFIG_DIR")
	if claude == "" {
		claude = filepath.Join(h, ".claude")
	}
	codex := os.Getenv("CODEX_HOME")
	if codex == "" {
		codex = filepath.Join(h, ".codex")
	}
	shared := filepath.Join(h, ".agents", "skills")
	list := []agentInfo{
		{name: "claude", title: "Claude Code", skills: filepath.Join(claude, "skills"),
			settings: filepath.Join(claude, "settings.json"), found: dirExists(claude)},
		{name: "codex", title: "Codex", skills: shared, found: dirExists(codex)},
		{name: "opencode", title: "OpenCode", skills: shared, found: dirExists(filepath.Join(h, ".config", "opencode"))},
		{name: "pi", title: "Pi", skills: shared, found: dirExists(filepath.Join(h, ".pi"))},
	}
	if project != "" {
		for i := range list {
			list[i].found = true
			if list[i].name == "claude" {
				list[i].skills = filepath.Join(project, ".claude", "skills")
				list[i].settings = filepath.Join(project, ".claude", "settings.json")
			} else {
				list[i].skills = filepath.Join(project, ".agents", "skills")
			}
		}
	}
	return list
}

// projectRoot: the repository the working directory is in, else it.
func projectRoot() (string, error) {
	if out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output(); err == nil {
		return strings.TrimSpace(string(out)), nil
	}
	return os.Getwd()
}

// chooseAgents: those named with --agent, else those found (else, with
// none found, the shared skills directory alone).
func chooseAgents(all []agentInfo, named []string) ([]agentInfo, error) {
	if len(named) == 0 {
		var out []agentInfo
		for _, a := range all {
			if a.found {
				out = append(out, a)
			}
		}
		if len(out) == 0 {
			out = append(out, agentInfo{name: "agents", title: "Agents", skills: filepath.Join(home(), ".agents", "skills")})
		}
		return out, nil
	}
	var out []agentInfo
	for _, n := range named {
		ok := false
		for _, a := range all {
			if a.name == n {
				out, ok = append(out, a), true
			}
		}
		if !ok {
			return nil, usageError{fmt.Sprintf("unknown agent %q (claude, codex, opencode, pi)", n)}
		}
	}
	return out, nil
}

// renderGuide: the guide as installed.
func renderGuide(naming bool) string {
	pathNote := ""
	if exe, err := os.Executable(); err == nil {
		if found, err := exec.LookPath(skillName); err != nil || !sameFile(found, exe) {
			pathNote = fmt.Sprintf("\n\nIt isn't on PATH here: run it as `%s`.", exe)
		}
	}
	namingText, namingFlag := "", "off"
	if naming {
		namingFlag = "on"
		namingText = "- Name your session after your task when you start one, unless the user\n" +
			"  named it: `atlantis session rename \"$REX_SESSION\" \"short task name\"`.\n"
	}
	r := strings.NewReplacer("{{PATH_NOTE}}", pathNote, "{{SESSION_NAMING}}", namingText,
		"{{VERSION}}", skillVersion, "{{NAMING}}", namingFlag)
	return r.Replace(skillGuide)
}

func sameFile(a, b string) bool {
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}

// skillState: current, outdated, missing, foreign or unreadable; and, if
// ours, whether session naming is on.
func skillState(dir string, want func(naming bool) string) (state string, naming bool) {
	data, err := os.ReadFile(filepath.Join(dir, "SKILL.md"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if dirExists(dir) {
			return "foreign", false
		}
		return "missing", false
	case err != nil:
		return "unreadable", false
	case !bytes.Contains(data, []byte(skillMarker)):
		return "foreign", false
	}
	naming = bytes.Contains(data, []byte("session-naming on"))
	if string(data) == want(naming) {
		return "current", naming
	}
	return "outdated", naming
}

// ---- the hook, in Claude Code's settings.json. ----------------------------

func hookCommand() string {
	exe, err := os.Executable()
	if err != nil {
		exe = skillName
	}
	return shellJoin([]string{exe}) + " skill hook"
}

func isOurHook(cmd string) bool {
	return strings.HasSuffix(cmd, " skill hook") && strings.Contains(cmd, skillName)
}

// hookState: current, outdated (ours, another command), missing.
func hookState(settings string) (string, error) {
	doc, err := readOrdered(settings)
	if err != nil {
		return "unreadable", err
	}
	state := "missing"
	eachHook(doc, func(cmd string) {
		if isOurHook(cmd) {
			if cmd == hookCommand() {
				state = "current"
			} else if state != "current" {
				state = "outdated"
			}
		}
	})
	return state, nil
}

// eachHook calls f with each SessionStart hook's command.
func eachHook(doc *ordered, f func(string)) {
	hooks, _ := doc.get("hooks").(*ordered)
	if hooks == nil {
		return
	}
	groups, _ := hooks.get("SessionStart").([]any)
	for _, g := range groups {
		if go_, ok := g.(*ordered); ok {
			hs, _ := go_.get("hooks").([]any)
			for _, h := range hs {
				if ho, ok := h.(*ordered); ok {
					cmd, _ := ho.get("command").(string)
					f(cmd)
				}
			}
		}
	}
}

// setHook adds the hook (on) or removes ours (off), keeping the rest of the
// file as it was (its keys' order too). Whether it changed anything.
func setHook(settings string, on bool, dry bool) (bool, error) {
	doc, err := readOrdered(settings)
	if err != nil {
		return false, err
	}
	changed, have := false, false
	hooks, _ := doc.get("hooks").(*ordered)
	var groups []any
	if hooks != nil {
		groups, _ = hooks.get("SessionStart").([]any)
	}
	// Ours out (and groups left empty by that).
	var kept []any
	for _, g := range groups {
		gp, ok := g.(*ordered)
		if !ok {
			kept = append(kept, g)
			continue
		}
		hs, _ := gp.get("hooks").([]any)
		var keep []any
		for _, h := range hs {
			ho, ok := h.(*ordered)
			cmd := ""
			if ok {
				cmd, _ = ho.get("command").(string)
			}
			if ok && isOurHook(cmd) {
				if on && cmd == hookCommand() && !have {
					keep = append(keep, h) // already there
					have = true
					continue
				}
				changed = true
				continue
			}
			keep = append(keep, h)
		}
		if len(keep) == 0 && len(hs) > 0 {
			continue
		}
		gp.set("hooks", keep)
		kept = append(kept, gp)
	}
	if on && !have {
		h := newOrdered()
		h.set("type", "command")
		h.set("command", hookCommand())
		g := newOrdered()
		g.set("hooks", []any{h})
		kept = append(kept, g)
		changed = true
	}
	if !changed || dry {
		return changed, nil
	}
	if hooks == nil {
		hooks = newOrdered()
		doc.set("hooks", hooks)
	}
	if len(kept) == 0 {
		hooks.del("SessionStart")
		if len(hooks.keys) == 0 {
			doc.del("hooks")
		}
	} else {
		hooks.set("SessionStart", kept)
	}
	return true, writeOrdered(settings, doc)
}

// ---- the commands. ---------------------------------------------------------

type skillFlags struct {
	agents  *stringList
	project *bool
	asJSON  *bool
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func (c *cli) skillTargets(sf skillFlags) ([]agentInfo, string, error) {
	project := ""
	if *sf.project {
		var err error
		if project, err = projectRoot(); err != nil {
			return nil, "", err
		}
	}
	var named []string
	if sf.agents != nil {
		named = *sf.agents
	}
	list, err := chooseAgents(agents(project), named)
	return list, project, err
}

// skill status: what is installed where.
func cmdSkillStatus(c *cli, args []string) error {
	fs := c.flags("[--project] [--json]")
	sf := skillFlags{project: fs.Bool("project", false, "this repository's, not the account's"),
		asJSON: fs.Bool("json", false, "as JSON")}
	if words, _, err := parse(fs, args); err != nil {
		return err
	} else if len(words) > 0 {
		return usageError{"skill status takes no arguments"}
	}
	project := ""
	if *sf.project {
		var err error
		if project, err = projectRoot(); err != nil {
			return err
		}
	}
	var rows []object
	for _, a := range agents(project) {
		dir := filepath.Join(a.skills, skillName)
		state, naming := skillState(dir, renderGuide)
		row := object{"agent": a.name, "title": a.title, "found": a.found, "skill": dir, "skill_state": state,
			"session_naming": naming}
		if a.settings != "" {
			hs, _ := hookState(a.settings)
			row["hook"], row["hook_state"] = a.settings, hs
		} else {
			row["hook_state"] = "unsupported"
		}
		rows = append(rows, row)
	}
	if *sf.asJSON {
		return c.printJSON(object{"agents": rows})
	}
	tw := c.table()
	fmt.Fprintln(tw, "AGENT\tFOUND\tSKILL\tHOOK\tWHERE\t")
	for _, r := range rows {
		found := "no"
		if r["found"] == true {
			found = "yes"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t\n", str(r, "title"), found, str(r, "skill_state"), str(r, "hook_state"),
			tilde(str(r, "skill")))
	}
	return tw.Flush()
}

func tilde(p string) string {
	if h := home(); h != "" && strings.HasPrefix(p, h+string(filepath.Separator)) {
		return "~" + p[len(h):]
	}
	return p
}

// skill setup: the skill (and Claude Code's hook) installed.
func cmdSkillSetup(c *cli, args []string) error {
	fs := c.flags("[--agent NAME]... [--project] [--session-naming[=false]] [--force] [--dry-run] [--json]")
	var named stringList
	fs.Var(&named, "agent", "claude, codex, opencode or pi (again for more; default: those installed)")
	sf := skillFlags{agents: &named, project: fs.Bool("project", false, "this repository, not your account"),
		asJSON: fs.Bool("json", false, "as JSON")}
	naming := fs.Bool("session-naming", false, "agents name their session after their task")
	force := fs.Bool("force", false, "replace an atlantis skill this didn't install")
	dry := fs.Bool("dry-run", false, "say what would change, change nothing")
	if words, _, err := parse(fs, args); err != nil {
		return err
	} else if len(words) > 0 {
		return usageError{"skill setup takes no arguments"}
	}
	namingSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "session-naming" {
			namingSet = true
		}
	})
	targets, _, err := c.skillTargets(sf)
	if err != nil {
		return err
	}
	var rows []object
	conflict := false
	done := map[string]bool{}
	for _, a := range targets {
		dir := filepath.Join(a.skills, skillName)
		row := object{"agent": a.name, "title": a.title, "skill": dir}
		if !done[dir] {
			done[dir] = true
			state, was := skillState(dir, renderGuide)
			on := *naming
			if !namingSet && state != "missing" && state != "foreign" {
				on = was // keep the choice installed
			}
			want := renderGuide(on)
			switch {
			case state == "foreign" && !*force:
				row["skill_result"] = "conflict"
				conflict = true
			case state == "current" && was == on:
				row["skill_result"] = "unchanged"
			default:
				row["skill_result"] = map[bool]string{true: "created", false: "updated"}[state == "missing"]
				if !*dry {
					if err := os.MkdirAll(dir, 0o755); err != nil {
						return err
					}
					if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(want), 0o644); err != nil {
						return err
					}
				}
			}
		} else {
			row["skill_result"] = "shared"
		}
		if a.settings != "" {
			changed, err := setHook(a.settings, true, *dry)
			if err != nil {
				return fmt.Errorf("%s: %w", a.settings, err)
			}
			row["hook"] = a.settings
			row["hook_result"] = map[bool]string{true: "added", false: "unchanged"}[changed]
		}
		rows = append(rows, row)
	}
	if *sf.asJSON {
		c.printJSON(object{"agents": rows, "dry_run": *dry})
	} else {
		for _, r := range rows {
			fmt.Fprintf(c.out, "%s\n  skill %s %s\n", str(r, "title"), str(r, "skill_result"), tilde(str(r, "skill")))
			if h := str(r, "hook"); h != "" {
				fmt.Fprintf(c.out, "  hook  %s %s\n", str(r, "hook_result"), tilde(h))
			}
		}
		if *dry {
			fmt.Fprintln(c.out, "(dry run: nothing changed)")
		}
		if conflict {
			fmt.Fprintln(c.err, "an atlantis skill not installed by this is there; --force replaces it")
		}
	}
	if conflict {
		return exitError{1}
	}
	return nil
}

// skill remove: ours taken out, from every agent (or those named).
func cmdSkillRemove(c *cli, args []string) error {
	fs := c.flags("[--agent NAME]... [--project] [--dry-run] [--json]")
	var named stringList
	fs.Var(&named, "agent", "claude, codex, opencode or pi (default: all)")
	sf := skillFlags{agents: &named, project: fs.Bool("project", false, "this repository's, not your account's"),
		asJSON: fs.Bool("json", false, "as JSON")}
	dry := fs.Bool("dry-run", false, "say what would change, change nothing")
	if words, _, err := parse(fs, args); err != nil {
		return err
	} else if len(words) > 0 {
		return usageError{"skill remove takes no arguments"}
	}
	project := ""
	if *sf.project {
		var err error
		if project, err = projectRoot(); err != nil {
			return err
		}
	}
	all := agents(project)
	targets := all
	if len(named) > 0 {
		var err error
		if targets, err = chooseAgents(all, named); err != nil {
			return err
		}
	}
	var rows []object
	done := map[string]bool{}
	for _, a := range targets {
		dir := filepath.Join(a.skills, skillName)
		row := object{"agent": a.name, "title": a.title, "skill": dir}
		if done[dir] {
			row["skill_result"] = "shared"
		} else {
			done[dir] = true
			switch state, _ := skillState(dir, renderGuide); state {
			case "current", "outdated":
				row["skill_result"] = "removed"
				if !*dry {
					if err := os.Remove(filepath.Join(dir, "SKILL.md")); err != nil {
						return err
					}
					os.Remove(dir) // if empty
				}
			case "foreign":
				row["skill_result"] = "not ours, kept"
			default:
				row["skill_result"] = state
			}
		}
		if a.settings != "" {
			if _, err := os.Stat(a.settings); err == nil {
				changed, err := setHook(a.settings, false, *dry)
				if err != nil {
					return fmt.Errorf("%s: %w", a.settings, err)
				}
				row["hook"], row["hook_result"] = a.settings, map[bool]string{true: "removed", false: "none"}[changed]
			}
		}
		rows = append(rows, row)
	}
	if *sf.asJSON {
		return c.printJSON(object{"agents": rows, "dry_run": *dry})
	}
	for _, r := range rows {
		fmt.Fprintf(c.out, "%s\n  skill %s %s\n", str(r, "title"), str(r, "skill_result"), tilde(str(r, "skill")))
		if h := str(r, "hook"); h != "" {
			fmt.Fprintf(c.out, "  hook  %s %s\n", str(r, "hook_result"), tilde(h))
		}
	}
	if *dry {
		fmt.Fprintln(c.out, "(dry run: nothing changed)")
	}
	return nil
}

// skill show: the guide.
func cmdSkillShow(c *cli, args []string) error {
	fs := c.flags("[--session-naming]")
	naming := fs.Bool("session-naming", false, "with the session naming rule")
	if words, _, err := parse(fs, args); err != nil {
		return err
	} else if len(words) > 0 {
		return usageError{"skill show takes no arguments"}
	}
	_, err := fmt.Fprint(c.out, renderGuide(*naming))
	return err
}

// skill hook: Claude Code's SessionStart hook. In an atlantis terminal, it
// tells the agent where it is (its standard output is added to the
// agent's context); elsewhere, nothing. It never fails the session.
func cmdSkillHook(c *cli, args []string) error {
	// How to resume this Claude Code, in any terminal that takes it.
	in := readHookInput(os.Stdin)
	reportClaudeResume(in)
	// Kept by terminal too, for `atlantis import tmux`: in a tmux pane the
	// report above goes nowhere.
	if why := saveClaudeRecord(in, time.Now()); why != "" && os.Getenv("ATLANTIS_HOOK_DEBUG") != "" {
		fmt.Fprintln(os.Stderr, "atlantis skill hook: not keeping Claude Code's resume record:", why)
	}
	block, session := os.Getenv("REX_BLOCK"), os.Getenv("REX_SESSION")
	if block == "" {
		return nil
	}
	label := ""
	if conn, err := c.connect(false); err == nil {
		if sessions, err := listSessions(c, conn); err == nil {
			for _, s := range sessions {
				if s.ID == session {
					label = s.Label
				}
			}
		}
		conn.Close()
	}
	where := shortID(session)
	if label != "" {
		where = fmt.Sprintf("%q (%s)", label, shortID(session))
	}
	fmt.Fprintf(c.out, "You are running in an atlantis terminal: session %s, block %s ($REX_SESSION, $REX_BLOCK). "+
		"The atlantis skill says how to open terminals beside this one, run and wait for programs there, and read "+
		"their output with the `atlantis` command.\n", where, shortID(block))
	return nil
}

// ---- JSON objects that keep their keys' order. -------------------------------

type ordered struct {
	keys []string
	vals map[string]any
}

func newOrdered() *ordered { return &ordered{vals: map[string]any{}} }

func (o *ordered) get(k string) any {
	if o == nil {
		return nil
	}
	return o.vals[k]
}

func (o *ordered) set(k string, v any) {
	if _, ok := o.vals[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.vals[k] = v
}

func (o *ordered) del(k string) {
	if _, ok := o.vals[k]; !ok {
		return
	}
	delete(o.vals, k)
	for i, x := range o.keys {
		if x == k {
			o.keys = append(o.keys[:i], o.keys[i+1:]...)
			break
		}
	}
}

func (o *ordered) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range o.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		vb, err := json.Marshal(o.vals[k])
		if err != nil {
			return nil, err
		}
		b.Write(kb)
		b.WriteByte(':')
		b.Write(vb)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// readOrdered: a JSON object file (missing: empty).
func readOrdered(path string) (*ordered, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && len(bytes.TrimSpace(data)) == 0) {
		return newOrdered(), nil
	}
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeOrdered(dec)
	if err != nil {
		return nil, fmt.Errorf("not JSON: %w", err)
	}
	o, ok := v.(*ordered)
	if !ok {
		return nil, errors.New("not a JSON object")
	}
	return o, nil
}

func decodeOrdered(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			o := newOrdered()
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				v, err := decodeOrdered(dec)
				if err != nil {
					return nil, err
				}
				o.set(kt.(string), v)
			}
			_, err := dec.Token()
			return o, err
		case '[':
			a := []any{}
			for dec.More() {
				v, err := decodeOrdered(dec)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			_, err := dec.Token()
			return a, err
		}
		return nil, fmt.Errorf("unexpected %v", t)
	default:
		return t, nil
	}
}

// writeOrdered: indented, written aside then moved into place.
func writeOrdered(path string, o *ordered) error {
	data, err := json.Marshal(o)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if err := json.Indent(&b, data, "", "  "); err != nil {
		return err
	}
	b.WriteByte('\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	mode := fs.FileMode(0o644)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	tmp := path + ".atlantis-tmp"
	if err := os.WriteFile(tmp, b.Bytes(), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
