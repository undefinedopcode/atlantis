// Package resume decides which programs a restored terminal may start
// again (program resume, OSC 7577): trust rules, as Rex's resume.trust
// settings have them.
//
// A rule names a command (claude --resume <uuid>), the flags the program
// may have been started with and whether each comes back, and the
// directories it may be resumed in:
//
//	rex.set("resume.trust.claude.dir", "~/code")
//	rex.set("resume.trust.claude.flags.--dangerously-skip-permissions", false)
//	rex.set("resume.trust.codex", false)
//	rex.set("resume.trust.nvim", {
//	  command = { "nvim", "-S", rex.match.under("~/.local/state/nvim/sessions") },
//	})
//	rex.set("resume.defaults", false)       -- no built-in rules
//
// A program's report is never taken as it is. Its command must match a
// rule's, the process that reported must be the program the command starts
// and run straight under the terminal's shell, and the command a restore
// runs is the rule's: the command part the report gave (checked against the
// pattern) and then the flags the rule keeps from the process's own command
// line. Nothing else the program said comes back.
package resume

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Values: how many arguments a flag takes.
const (
	ValuesNone     = ""
	ValuesOne      = "1"
	ValuesOptional = "optional"
	ValuesMany     = "many"
)

// Flag is how a rule treats one flag.
type Flag struct {
	Keep   bool
	Values string
}

// Elem is one element of a rule's command after the program.
type Elem struct {
	Words []string // any one of these exactly
	Match string   // or "uuid", "id", "under"
	Dir   string   // for "under", as written
}

func (e Elem) String() string {
	switch e.Match {
	case "uuid":
		return "<uuid>"
	case "id":
		return "<id>"
	case "any":
		return "<any>"
	case "under":
		return "<path under " + e.Dir + ">"
	}
	return strings.Join(e.Words, "|")
}

// Rule is one trust rule.
type Rule struct {
	Name    string
	Program string // a name, or an absolute path
	Command []Elem // after the program
	Flags   map[string]Flag
	HasFlag bool     // a flags table was given (even an empty one)
	Dirs    []string // as written; none: anywhere
	// Detect: the rule also names a program that never reports, found in a
	// terminal's foreground (API revision 27, detect.go). Run, with it: the
	// fixed command to start in its place.
	Detect  bool
	Run     []string
	Source  string   // "built in", or where it was set
	Changes []string // what the configuration changed in a built-in rule
}

// CommandText: the command as a person reads it.
func (r *Rule) CommandText() string {
	parts := []string{r.Program}
	for _, e := range r.Command {
		parts = append(parts, e.String())
	}
	return strings.Join(parts, " ")
}

// FlagCounts: how many flags it keeps and drops.
func (r *Rule) FlagCounts() (kept, dropped int) {
	for _, f := range r.Flags {
		if f.Keep {
			kept++
		} else {
			dropped++
		}
	}
	return
}

func (r *Rule) clone() *Rule {
	c := *r
	c.Command = append([]Elem(nil), r.Command...)
	c.Dirs = append([]string(nil), r.Dirs...)
	c.Changes = append([]string(nil), r.Changes...)
	c.Run = append([]string(nil), r.Run...)
	if r.Flags != nil {
		c.Flags = make(map[string]Flag, len(r.Flags))
		for k, v := range r.Flags {
			c.Flags[k] = v
		}
	}
	return &c
}

// Op is one setting the configuration made, in order: a key below
// "resume." and its value (false, a string, a list ([]any), or a table
// (map[string]any; a Lua table's list part under "1", "2", …), with
// rex.match values as {"__rexmatch": kind, "dir": …}).
type Op struct {
	Key    string
	Value  any
	Source string // init.lua:12
}

// Diagnostic is a warning about the rules.
type Diagnostic struct {
	Source  string
	Message string
}

// Rules is the set in force.
type Rules struct {
	List        []*Rule  // by name
	Off         []string // the rules not in force, and why
	Diagnostics []Diagnostic
	// Incomplete: the configuration failed before its end and no load has
	// worked, so nothing is trusted.
	Incomplete bool
	home       string
}

// Home is the directory "~" stands for.
// Rule: the rule in force by that name, or nil.
func (rs *Rules) Rule(name string) *Rule {
	if rs == nil {
		return nil
	}
	for _, r := range rs.List {
		if r.Name == name {
			return r
		}
	}
	return nil
}

func Home() string {
	h, _ := os.UserHomeDir()
	return h
}

// IncompleteRules trusts nothing: the configuration didn't load.
func IncompleteRules() *Rules { return &Rules{Incomplete: true, home: Home()} }

// Builtins is the rules with no configuration.
func Builtins() *Rules { return Build(nil, Home()) }

type entry struct {
	rule      *Rule
	builtin   bool   // came from a built-in rule and wasn't set in full
	removed   string // where it was removed
	broken    string // where a mistake left it out
	brokenWhy string
}

// Build applies the configuration's settings to the built-in rules.
func Build(ops []Op, home string) *Rules {
	rs := &Rules{home: home}
	entries := map[string]*entry{}
	for _, r := range builtinRules() {
		entries[r.Name] = &entry{rule: r, builtin: true}
	}
	defaultsOff := ""
	var partial []Op // changes to parts of built-in rules
	warn := func(src, format string, a ...any) {
		rs.Diagnostics = append(rs.Diagnostics, Diagnostic{src, fmt.Sprintf(format, a...)})
	}
	for _, op := range ops {
		key := strings.TrimPrefix(op.Key, "resume.")
		if key == "defaults" {
			b, ok := op.Value.(bool)
			if !ok {
				warn(op.Source, "setting: resume.defaults: want true or false")
				continue
			}
			if b {
				defaultsOff = ""
			} else {
				defaultsOff = op.Source
			}
			continue
		}
		rest, ok := strings.CutPrefix(key, "trust.")
		if !ok || rest == "" {
			warn(op.Source, "setting: resume.%s: unknown setting", key)
			continue
		}
		name, part, _ := strings.Cut(rest, ".")
		if !ruleName.MatchString(name) {
			warn(op.Source, "setting: resume.trust.%s: a rule's name is letters, digits, _ and -", name)
			continue
		}
		e := entries[name]
		if part == "" {
			// The whole rule: false removes it, a table replaces it.
			if b, ok := op.Value.(bool); ok && !b {
				entries[name] = &entry{removed: op.Source}
				continue
			}
			r, err := parseRule(name, op.Value)
			if err != nil {
				warn(op.Source, "setting: resume.trust.%s: %v, so this rule is ignored", name, err)
				entries[name] = &entry{broken: op.Source}
				continue
			}
			r.Source = op.Source
			entries[name] = &entry{rule: r}
			continue
		}
		if e == nil || e.rule == nil {
			if e != nil && e.broken != "" {
				continue // already left out
			}
			warn(op.Source, "setting: resume.trust.%s: there is no rule %q to change", rest, name)
			continue
		}
		if e.builtin {
			partial = append(partial, op)
		}
		if err := applyPart(e.rule, part, op.Value); err != nil {
			warn(op.Source, "setting: resume.trust.%s: %v, so this rule is ignored", name, err)
			e.broken, e.rule = op.Source, nil
			continue
		}
		if e.builtin {
			e.rule.Changes = append(e.rule.Changes, describePart(part, op.Value)+" ("+op.Source+")")
		}
	}
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		e := entries[n]
		switch {
		case e.removed != "":
			rs.Off = append(rs.Off, fmt.Sprintf("%s removed at %s", n, e.removed))
		case e.broken != "":
			rs.Off = append(rs.Off, fmt.Sprintf("%s left out for a mistake, see the warning for %s", n, e.broken))
		case e.builtin && defaultsOff != "":
			rs.Off = append(rs.Off, fmt.Sprintf("%s off because resume.defaults is false at %s", n, defaultsOff))
		case e.rule != nil:
			rs.List = append(rs.List, e.rule)
		}
	}
	if defaultsOff != "" {
		for _, op := range partial {
			warn(op.Source, "setting: %s: resume.defaults is false, so the built-in rule this changes is not in force", op.Key)
		}
	}
	return rs
}

var ruleName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// parseRule reads a whole rule: {command = {...}, flags = {...}, dir = ...}.
func parseRule(name string, v any) (*Rule, error) {
	t, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("want false or a table with command")
	}
	r := &Rule{Name: name}
	for k, val := range t {
		var err error
		switch k {
		case "command":
			err = parseCommand(r, val)
		case "flags":
			r.Flags, r.HasFlag = map[string]Flag{}, true
			ft, ok := val.(map[string]any)
			if !ok {
				if l, isList := val.([]any); isList && len(l) == 0 {
					break // an empty table
				}
				return nil, fmt.Errorf("flags: want a table keyed by flag")
			}
			for flag, spec := range ft {
				f, ferr := parseFlag(flag, spec)
				if ferr != nil {
					return nil, fmt.Errorf("flags: %w", ferr)
				}
				r.Flags[flag] = *f
			}
		case "dir":
			r.Dirs, err = parseDirs(val)
		case "detect":
			b, ok := val.(bool)
			if !ok {
				err = fmt.Errorf("detect: want true or false")
			}
			r.Detect = b
		case "run":
			r.Run, err = parseRun(val)
		default:
			err = fmt.Errorf("unknown field %q, want command, flags, dir, detect or run", k)
		}
		if err != nil {
			return nil, err
		}
	}
	if r.Program == "" {
		return nil, fmt.Errorf("no command")
	}
	return r, checkDetect(r)
}

// checkDetect: what only a detect rule may have, as Rex words it.
func checkDetect(r *Rule) error {
	if r.Detect {
		return nil
	}
	if len(r.Run) > 0 {
		return fmt.Errorf("run needs detect = true, because Rex starts run only in place of a program it detected. Set detect = true, or remove run")
	}
	for _, e := range r.Command {
		if e.Match == "any" {
			return fmt.Errorf("rex.match.any needs detect = true, because a program that reports could put anything in its place")
		}
	}
	return nil
}

// parseRun reads run: fixed words, the program first, no matchers.
func parseRun(v any) ([]string, error) {
	l, ok := v.([]any)
	if !ok || len(l) == 0 {
		return nil, fmt.Errorf("run: want a list of words, the program first")
	}
	out := make([]string, len(l))
	for i, x := range l {
		w, ok := x.(string)
		if !ok || i == 0 && w == "" {
			return nil, fmt.Errorf("run: element %d: want a word (run has no matchers)", i+1)
		}
		out[i] = w
	}
	return out, nil
}

func parseCommand(r *Rule, v any) error {
	l, ok := v.([]any)
	if !ok || len(l) == 0 {
		return fmt.Errorf("command: want a list, the program first")
	}
	prog, ok := l[0].(string)
	if !ok || prog == "" || strings.HasPrefix(prog, "-") || strings.Contains(prog, "/") && !filepath.IsAbs(prog) {
		return fmt.Errorf("command: the first element is the program's name or an absolute path")
	}
	r.Program, r.Command = prog, nil
	for i, x := range l[1:] {
		e, err := parseElem(x)
		if err != nil {
			return fmt.Errorf("command: element %d: %w", i+2, err)
		}
		r.Command = append(r.Command, e)
	}
	return nil
}

func parseElem(v any) (Elem, error) {
	switch x := v.(type) {
	case string:
		return Elem{Words: []string{x}}, nil
	case []any:
		var e Elem
		for _, w := range x {
			s, ok := w.(string)
			if !ok {
				return e, fmt.Errorf("a list of alternatives holds strings")
			}
			e.Words = append(e.Words, s)
		}
		if len(e.Words) == 0 {
			return e, fmt.Errorf("an empty list of alternatives")
		}
		return e, nil
	case map[string]any:
		kind, _ := x["__rexmatch"].(string)
		switch kind {
		case "uuid", "id", "any":
			return Elem{Match: kind}, nil
		case "under":
			dir, _ := x["dir"].(string)
			if dir == "" || !(filepath.IsAbs(dir) || dir == "~" || strings.HasPrefix(dir, "~/")) {
				return Elem{}, fmt.Errorf("rex.match.under takes an absolute directory or one under ~")
			}
			return Elem{Match: "under", Dir: dir}, nil
		}
	}
	return Elem{}, fmt.Errorf("want a string, a list of strings, or rex.match.uuid, rex.match.id, rex.match.any or rex.match.under(dir)")
}

func parseFlag(name string, v any) (*Flag, error) {
	if !strings.HasPrefix(name, "-") || name == "-" || name == "--" || strings.Contains(name, "=") {
		return nil, fmt.Errorf("%q isn't a flag", name)
	}
	action := func(s string) (bool, error) {
		switch s {
		case "keep":
			return true, nil
		case "drop":
			return false, nil
		}
		return false, fmt.Errorf("%q: unknown action %q, want \"keep\" or \"drop\"", name, s)
	}
	switch x := v.(type) {
	case string:
		keep, err := action(x)
		if err != nil {
			return nil, err
		}
		return &Flag{Keep: keep}, nil
	case map[string]any, []any:
		var first, values any
		if m, ok := x.(map[string]any); ok {
			// { "keep", values = 1 } or { action = "keep", values = 1 }
			first, values = m["1"], m["values"]
			if a, named := m["action"]; named {
				if first != nil {
					return nil, fmt.Errorf("%q: give the action once", name)
				}
				first = a
			}
			for k := range m {
				if k != "1" && k != "values" && k != "action" {
					return nil, fmt.Errorf("%q: unknown field %q, want an action and values", name, k)
				}
			}
		} else if l := x.([]any); len(l) == 1 {
			first = l[0]
		}
		s, ok := first.(string)
		if !ok {
			return nil, fmt.Errorf("%q: want \"keep\" or \"drop\" first", name)
		}
		keep, err := action(s)
		if err != nil {
			return nil, err
		}
		f := &Flag{Keep: keep}
		switch val := values.(type) {
		case nil:
		case float64:
			if val != 1 {
				return nil, fmt.Errorf("%q: values is 1, \"optional\" or \"many\"", name)
			}
			f.Values = ValuesOne
		case string:
			if val != ValuesOptional && val != ValuesMany {
				return nil, fmt.Errorf("%q: values is 1, \"optional\" or \"many\"", name)
			}
			f.Values = val
		default:
			return nil, fmt.Errorf("%q: values is 1, \"optional\" or \"many\"", name)
		}
		return f, nil
	}
	return nil, fmt.Errorf("%q: want \"keep\", \"drop\", false or a table", name)
}

func parseDirs(v any) ([]string, error) {
	var out []string
	add := func(x any) error {
		s, ok := x.(string)
		if !ok || !(filepath.IsAbs(s) || s == "~" || strings.HasPrefix(s, "~/")) {
			return fmt.Errorf("dir: want an absolute directory or one under ~, or a list of them")
		}
		out = append(out, s)
		return nil
	}
	switch x := v.(type) {
	case string:
		return out, add(x)
	case []any:
		for _, d := range x {
			if err := add(d); err != nil {
				return nil, err
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("dir: an empty list")
		}
		return out, nil
	}
	return nil, fmt.Errorf("dir: want an absolute directory or one under ~, or a list of them")
}

// applyPart changes part of a rule: "dir", "command", "flags.<flag>".
func applyPart(r *Rule, part string, v any) error {
	switch {
	case part == "dir":
		d, err := parseDirs(v)
		if err != nil {
			return err
		}
		r.Dirs = d
	case part == "command":
		if err := parseCommand(r, v); err != nil {
			return err
		}
		return checkDetect(r)
	case part == "detect":
		b, ok := v.(bool)
		if !ok {
			return fmt.Errorf("detect: want true or false")
		}
		r.Detect = b
		return checkDetect(r)
	case part == "run":
		run, err := parseRun(v)
		if err != nil {
			return err
		}
		r.Run = run
		return checkDetect(r)
	case strings.HasPrefix(part, "flags."):
		flag := part[len("flags."):]
		if r.Flags == nil {
			r.Flags, r.HasFlag = map[string]Flag{}, true
		}
		if b, ok := v.(bool); ok && !b {
			if !strings.HasPrefix(flag, "-") {
				return fmt.Errorf("%q isn't a flag", flag)
			}
			delete(r.Flags, flag)
			return nil
		}
		f, err := parseFlag(flag, v)
		if err != nil {
			return fmt.Errorf("flags: %w", err)
		}
		r.Flags[flag] = *f
	default:
		return fmt.Errorf("unknown part %q, want dir, command, detect, run or flags.<flag>", part)
	}
	return nil
}

func describePart(part string, v any) string {
	switch {
	case part == "dir":
		d, _ := parseDirs(v)
		return "dir: " + strings.Join(d, ", ")
	case strings.HasPrefix(part, "flags."):
		flag := part[len("flags."):]
		if b, ok := v.(bool); ok && !b {
			return flag + " removed"
		}
		if f, err := parseFlag(flag, v); err == nil {
			return flag + " " + map[bool]string{true: "kept", false: "dropped"}[f.Keep]
		}
	}
	return part + " changed"
}

// expand: "~" and "~/x" to the home directory.
func (rs *Rules) expand(p string) string {
	if p == "~" {
		return rs.home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(rs.home, p[2:])
	}
	return filepath.Clean(p)
}
