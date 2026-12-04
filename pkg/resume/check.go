package resume

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/undefinedopcode/atlantis/pkg/proc"
)

// Why a record isn't trusted (Rex's untrusted_reason values).
const (
	NoRule           = "no_rule"
	ProgramDiffers   = "program_differs"
	Wrapped          = "wrapped"
	FlagNotListed    = "flag_not_listed"
	FlagValue        = "flag_value"
	FlagsDiffer      = "flags_differ"
	DirNotAllowed    = "dir_not_allowed"
	LaunchUnreadable = "launch_unreadable"
	ConfigIncomplete = "config_incomplete"
	ExtraArgument    = "extra_argument" // a detected command line has an argument the rule doesn't name
	WordExcepted     = "word_excepted"  // the first plain argument is one of the rule's except words (crush run)
)

// Verdict is what the rules make of a record.
type Verdict struct {
	Trusted bool
	Rule    string // the rule that named the command
	Reason  string // when not trusted
	// Command is what a restore runs: the reported command part, then the
	// flags the rule keeps from the process's command line (a rule without
	// flags: the report, which must be the command part alone).
	Command []string
}

// Process is how the reporting process is looked at: its pid, the
// terminal's first process, and readers (proc's by default).
type Process struct {
	Pid, Leader int
	Argv        func(int) []string
	Name        func(int) string
	Exe         func(int) string
	Parent      func(int) int
}

// Live looks at a process on this machine.
func Live(pid, leader int) Process {
	return Process{Pid: pid, Leader: leader, Argv: proc.Argv, Name: proc.Name, Exe: proc.Exe, Parent: proc.Parent}
}

// Check decides a live record: argv as reported, cwd its directory (the
// record's, else the process's).
func (rs *Rules) Check(argv []string, cwd string, p Process) Verdict {
	if rs == nil || rs.Incomplete {
		return Verdict{Reason: ConfigIncomplete}
	}
	r, n := rs.find(argv)
	if r == nil {
		return Verdict{Reason: NoRule}
	}
	v := Verdict{Rule: r.Name}
	a := p.Argv(p.Pid)
	if len(a) == 0 {
		v.Reason = LaunchUnreadable
		return v
	}
	args, ok := programArgs(r, a, p)
	if !ok {
		v.Reason = ProgramDiffers
		return v
	}
	if wrapped(p) {
		v.Reason = Wrapped
		return v
	}
	// The command is built, as Rex builds it since API revision 25: the
	// part of the report the rule names, then the flags the rule keeps
	// from the process's own command line. What the report has after that
	// part doesn't count (a hook may report another copy's flags).
	command := append([]string(nil), argv[:n]...)
	if r.HasFlag {
		kept, reason := parseFlags(r, args)
		if reason != "" {
			v.Reason = reason
			return v
		}
		if r.excepted(args) {
			v.Reason = WordExcepted
			return v
		}
		command = append(command, kept...)
	} else if len(argv) != n {
		v.Reason = FlagsDiffer
		return v
	}
	if !rs.dirAllowed(r, cwd, false) {
		v.Reason = DirNotAllowed
		return v
	}
	v.Trusted, v.Command = true, command
	return v
}

// CheckSaved decides a saved command again, at a restore: the rules in
// force now must name it, the directory must be allowed (links followed),
// and a rex.match.under path must still be under its directory once links
// are followed.
func (rs *Rules) CheckSaved(command []string, cwd string) Verdict {
	if rs == nil || rs.Incomplete {
		return Verdict{Reason: ConfigIncomplete}
	}
	r, n := rs.find(command)
	if r == nil {
		return Verdict{Reason: NoRule}
	}
	v := Verdict{Rule: r.Name}
	for i, e := range r.Command {
		if e.Match == "under" {
			real, err := filepath.EvalSymlinks(command[1+i])
			dir, err2 := filepath.EvalSymlinks(rs.expand(e.Dir))
			if err != nil || err2 != nil || !strictlyUnder(real, dir) {
				v.Reason = NoRule
				return v
			}
		}
	}
	if r.HasFlag {
		kept, other, reason := readFlags(r, command[n:])
		if reason != "" || other || len(kept) != len(command)-n {
			v.Reason = FlagsDiffer // a flag the rule now drops or doesn't list
			return v
		}
	} else if len(command) != n {
		v.Reason = FlagsDiffer
		return v
	}
	if !rs.dirAllowed(r, cwd, true) {
		v.Reason = DirNotAllowed
		return v
	}
	v.Trusted, v.Command = true, command
	return v
}

// find: the first rule (by name) whose command starts argv, and how many
// of argv's elements the command takes.
func (rs *Rules) find(argv []string) (*Rule, int) {
	for _, r := range rs.List {
		if r.hasAny() {
			continue // rex.match.any is for detected programs only: a report could put anything there
		}
		if n := len(r.Command) + 1; len(argv) >= n && rs.matches(r, argv) {
			return r, n
		}
	}
	return nil, 0
}

var (
	uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	idRe   = regexp.MustCompile(`^[A-Za-z0-9_]{1,128}$`)
	// rex.match.name, as Rex 1.0.2 decides it (probed): my-proj,
	// 1234.tty.host, deploy/web; not starting with ".", "-" or "/", and no
	// path element starting with "." (so no "." or "..").
	nameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:/-]{0,254}$`)
)

func (rs *Rules) matches(r *Rule, argv []string) bool {
	if !slices.Contains(r.Programs, argv[0]) {
		return false // a name matches only that name, never a path
	}
	for i, e := range r.Command {
		if !rs.matchElem(e, argv[1+i]) {
			return false
		}
	}
	return true
}

// matchElem: one argument against one element of a rule's command.
func (rs *Rules) matchElem(e Elem, s string) bool {
	if e.Prefix != "" {
		rest, ok := strings.CutPrefix(s, e.Prefix)
		if !ok {
			return false
		}
		s = rest
	}
	switch e.Match {
	case "uuid":
		return uuidRe.MatchString(s)
	case "id":
		return idRe.MatchString(s)
	case "name":
		return nameRe.MatchString(s) && !strings.Contains(s, "/.")
	case "any":
		return s != "" && !strings.HasPrefix(s, "-")
	case "under":
		// As text: absolute, nothing like "..", inside but not the
		// directory itself.
		return filepath.IsAbs(s) && filepath.Clean(s) == s && strictlyUnder(s, rs.expand(e.Dir))
	}
	return slices.Contains(e.Words, s)
}

func strictlyUnder(p, dir string) bool {
	dir = strings.TrimSuffix(dir, "/")
	return strings.HasPrefix(p, dir+"/") && len(p) > len(dir)+1
}

// dirAllowed: no dirs, or cwd is one of them or inside one.
func (rs *Rules) dirAllowed(r *Rule, cwd string, followLinks bool) bool {
	if len(r.Dirs) == 0 {
		return true
	}
	if cwd == "" {
		return false
	}
	if followLinks {
		if real, err := filepath.EvalSymlinks(cwd); err == nil {
			cwd = real
		}
	}
	for _, d := range r.Dirs {
		dir := rs.expand(d)
		if followLinks {
			if real, err := filepath.EvalSymlinks(dir); err == nil {
				dir = real
			}
		}
		if rel, err := filepath.Rel(dir, cwd); err == nil && (rel == "." || rel != ".." && !strings.HasPrefix(rel, "../")) {
			return true
		}
	}
	return false
}

// Interpreters a program may run under, such as node for an npm install of
// Claude Code (node /opt/homebrew/bin/claude).
var interpreters = map[string]bool{"node": true, "bun": true, "deno": true, "python": true, "python3": true}

// pythonValueOpts: Python's options that take the next argument as their
// value (-W ignore, -X utf8). -c and -m run something other than a script.
var pythonValueOpts = map[string]bool{"-W": true, "-X": true}

// scriptIndex: where the script is in an interpreter's command line, past
// the options before it (Python's: "python3 -I launcher.py", as Hermes
// starts), or -1.
func scriptIndex(a []string) int {
	if len(a) < 2 {
		return -1
	}
	base := filepath.Base(a[0])
	if !strings.HasPrefix(base, "python") {
		return 1
	}
	for i := 1; i < len(a); i++ {
		x := a[i]
		switch {
		case x == "--":
			if i+1 < len(a) {
				return i + 1
			}
			return -1
		case x == "-" || !strings.HasPrefix(x, "-"):
			return i
		case x == "-c" || x == "-m" || strings.HasPrefix(x, "-c") || strings.HasPrefix(x, "-m") && !strings.HasPrefix(x, "--"):
			return -1 // a command or a module, not a script
		case pythonValueOpts[x]:
			i++ // its value
		}
	}
	return -1
}

func isPython(name string) bool {
	b := filepath.Base(name)
	if !strings.HasPrefix(b, "python") {
		return false
	}
	rest := strings.TrimLeft(b[len("python"):], "0123456789.")
	return rest == ""
}

// programArgs: whether the process is the program the rule's command
// starts (under any of its names), and if so its arguments after the
// program.
func programArgs(r *Rule, a []string, p Process) ([]string, bool) {
	for _, prog := range r.Programs {
		if args, ok := programArgsAs(prog, a, p); ok {
			return args, true
		}
	}
	return nil, false
}

func programArgsAs(prog string, a []string, p Process) ([]string, bool) {
	is := func(arg string) bool {
		if filepath.IsAbs(prog) {
			if arg == prog {
				return true
			}
			x, err1 := filepath.EvalSymlinks(arg)
			y, err2 := filepath.EvalSymlinks(prog)
			return err1 == nil && err2 == nil && x == y
		}
		return filepath.Base(strings.TrimPrefix(arg, "-")) == prog
	}
	// A script: its interpreter (and, for Python, its options), then it (a
	// shell script's #! gives "/bin/sh /path/script …", and the process is
	// named after the script, so this comes first).
	if len(a) >= 2 && (interpreters[filepath.Base(a[0])] || isPython(a[0]) || IsShell(a[0])) {
		if i := scriptIndex(a); i > 0 && is(a[i]) {
			return a[i+1:], true
		}
	}
	if is(a[0]) || !filepath.IsAbs(prog) && p.Name != nil && p.Name(p.Pid) == prog ||
		filepath.IsAbs(prog) && p.Exe != nil && p.Exe(p.Pid) == prog {
		return a[1:], true
	}
	return nil, false
}

// Shells a program may run straight under.
var shells = map[string]bool{"bash": true, "zsh": true, "fish": true, "nu": true, "sh": true, "ash": true,
	"dash": true, "ksh": true, "mksh": true, "oksh": true, "pdksh": true, "yash": true, "tcsh": true, "csh": true}

// IsShell: whether a process name is a shell's ("-zsh" for a login one).
func IsShell(name string) bool { return shells[filepath.Base(strings.TrimPrefix(name, "-"))] }

// wrapped: something other than a shell stands between the process and
// the terminal's first process.
func wrapped(p Process) bool {
	if p.Pid == p.Leader {
		return false
	}
	at := p.Pid
	for i := 0; i < 32; i++ {
		up := p.Parent(at)
		if up == p.Leader {
			return false
		}
		if up <= 1 || !IsShell(p.Name(up)) {
			return true
		}
		at = up
	}
	return true
}

// excepted: the first plain argument of a command line (after the
// program) is one of the rule's except words. The first plain argument is
// the first that isn't a flag the rule lists or one of that flag's values;
// nothing after a bare "--" counts.
func (r *Rule) excepted(a []string) bool {
	if len(r.Except) == 0 {
		return false
	}
	for i := 0; i < len(a); i++ {
		x := a[i]
		if x == "--" {
			return false
		}
		if !strings.HasPrefix(x, "-") || x == "-" {
			return slices.Contains(r.Except, x)
		}
		name, hasEq := x, false
		if strings.HasPrefix(x, "--") {
			if k, _, ok := strings.Cut(x, "="); ok {
				name, hasEq = k, true
			}
		}
		f, ok := r.Flags[name]
		if !ok || hasEq {
			continue
		}
		switch f.Values {
		case ValuesOne:
			i++
		case ValuesOptional:
			if i+1 < len(a) && !strings.HasPrefix(a[i+1], "-") {
				i++
			}
		case ValuesMany:
			for i+1 < len(a) && !strings.HasPrefix(a[i+1], "-") {
				i++
			}
		}
	}
	return false
}

// parseFlags reads a command line's arguments by the rule's flags: the
// arguments of the flags it keeps, as they were, or why it can't. Anything
// that isn't a flag or a flag's value is left out, as is everything after
// a bare "--".
func parseFlags(r *Rule, a []string) (kept []string, reason string) {
	kept, _, reason = readFlags(r, a)
	return
}

// readFlags is parseFlags, and also says whether anything was left out
// (an argument that isn't a flag or a flag's value, or a "--").
func readFlags(r *Rule, a []string) (kept []string, other bool, reason string) {
	for i := 0; i < len(a); i++ {
		x := a[i]
		if x == "--" {
			return kept, true, ""
		}
		if !strings.HasPrefix(x, "-") || x == "-" {
			other = true
			continue
		}
		name, hasEq := x, false
		if strings.HasPrefix(x, "--") {
			if k, _, ok := strings.Cut(x, "="); ok {
				name, hasEq = k, true
			}
		}
		f, ok := r.Flags[name]
		if !ok {
			return nil, other, FlagNotListed
		}
		j := i + 1 // past the flag and its values
		switch f.Values {
		case ValuesNone:
			if hasEq {
				return nil, other, FlagValue
			}
		case ValuesOne:
			if !hasEq {
				if j >= len(a) {
					return nil, other, FlagValue
				}
				j++
			}
		case ValuesOptional:
			if !hasEq && j < len(a) && !strings.HasPrefix(a[j], "-") {
				j++
			}
		case ValuesMany:
			if !hasEq && (j >= len(a) || strings.HasPrefix(a[j], "-")) {
				return nil, other, FlagValue
			}
			for j < len(a) && !strings.HasPrefix(a[j], "-") {
				j++
			}
		}
		if f.Keep {
			kept = append(kept, a[i:j]...)
		}
		i = j - 1
	}
	return kept, other, ""
}

// Report is the command a program's own reporter (the Claude Code hook)
// should give for it: the command part, then the flags the rule keeps from
// the process's arguments (args after the program).
func Report(r *Rule, commandPart, args []string) ([]string, string) {
	kept, reason := parseFlags(r, args)
	if reason != "" {
		return nil, reason
	}
	return append(append([]string(nil), commandPart...), kept...), ""
}

// ProgramArgs: the process's arguments after the program, if it is the
// rule's program (for a reporter).
func ProgramArgs(r *Rule, p Process) ([]string, bool) {
	a := p.Argv(p.Pid)
	if len(a) == 0 {
		return nil, false
	}
	return programArgs(r, a, p)
}
