package resume

import (
	"path/filepath"
	"slices"
	"strings"
)

// Detected programs (Rex's API revision 27): a rule with detect = true
// also names a program that never reports. The server looks at each
// terminal's foreground program; one a detect rule names gets a record,
// built from its own command line:
//
//   - The command line must be the rule's command word for word; only
//     flags the rule lists may come before, between or after its words (a
//     rule without flags allows none). Fewer words, or other words: the
//     rule doesn't name it, and there is no record. More: extra_argument.
//   - rex.match.any is one argument that isn't empty and doesn't start
//     with "-"; rex.match.under(dir) also takes a path relative to the
//     program's directory, and it comes back as typed.
//   - The command comes back under the rule's name for the program, with
//     the flags in the order they were typed, less those the rule drops;
//     or, with run, as the fixed words of run.
//   - Empty arguments at the end of a command line are ignored.

// HasDetect: any rule in force is a detect rule.
func (rs *Rules) HasDetect() bool {
	if rs == nil || rs.Incomplete {
		return false
	}
	for _, r := range rs.List {
		if r.Detect {
			return true
		}
	}
	return false
}

func (r *Rule) hasAny() bool {
	for _, e := range r.Command {
		if e.Match == "any" {
			return true
		}
	}
	return false
}

// Detect decides the foreground program p, whose command line is argv
// and directory cwd. named: a detect rule names it (so it has a record,
// trusted or not). The verdict's Command is what a restart runs.
func (rs *Rules) Detect(argv []string, cwd string, p Process) (v Verdict, named bool) {
	if rs == nil || rs.Incomplete {
		return Verdict{Reason: ConfigIncomplete}, false
	}
	for len(argv) > 0 && argv[len(argv)-1] == "" {
		argv = argv[:len(argv)-1]
	}
	if len(argv) == 0 {
		return Verdict{}, false
	}
	for _, r := range rs.List {
		if !r.Detect {
			continue
		}
		args, ok := programArgs(r, argv, p)
		if !ok {
			continue
		}
		built, reason, ok := rs.detectArgs(r, args, cwd)
		if !ok {
			continue
		}
		v = Verdict{Rule: r.Name}
		switch {
		case reason != "":
			v.Reason = reason
		case p.Parent != nil && wrapped(p):
			v.Reason = Wrapped
		case !rs.dirAllowed(r, cwd, false):
			v.Reason = DirNotAllowed
		default:
			v.Trusted = true
			if len(r.Run) > 0 {
				v.Command = append([]string(nil), r.Run...)
			} else {
				v.Command = append([]string{r.Program()}, built...)
			}
		}
		return v, true
	}
	return Verdict{}, false
}

// detectArgs matches a command line's arguments (after the program) to a
// detect rule: ok, whether the rule names it; the arguments that come back
// (kept flags and the words, as typed), or why it isn't trusted.
func (rs *Rules) detectArgs(r *Rule, a []string, cwd string) (out []string, reason string, ok bool) {
	var words []string
	extra := false // a "--": an argument the rule can't name
	for i := 0; i < len(a); i++ {
		x := a[i]
		if x == "--" {
			extra = true
			continue
		}
		if !strings.HasPrefix(x, "-") || x == "-" {
			words = append(words, x)
			out = append(out, x)
			continue
		}
		name, hasEq := x, false
		if strings.HasPrefix(x, "--") {
			if k, _, found := strings.Cut(x, "="); found {
				name, hasEq = k, true
			}
		}
		f, listed := r.Flags[name]
		if !listed {
			if reason == "" {
				reason = FlagNotListed
			}
			continue
		}
		j := i + 1
		switch f.Values {
		case ValuesNone:
			if hasEq && reason == "" {
				reason = FlagValue
			}
		case ValuesOne:
			if !hasEq {
				if j >= len(a) {
					if reason == "" {
						reason = FlagValue
					}
				} else {
					j++
				}
			}
		case ValuesOptional:
			if !hasEq && j < len(a) && !strings.HasPrefix(a[j], "-") {
				j++
			}
		case ValuesMany:
			if !hasEq && (j >= len(a) || strings.HasPrefix(a[j], "-")) {
				if reason == "" {
					reason = FlagValue
				}
			}
			for j < len(a) && !strings.HasPrefix(a[j], "-") {
				j++
			}
		}
		if f.Keep {
			out = append(out, a[i:j]...)
		}
		i = j - 1
	}
	if len(words) < len(r.Command) {
		return nil, "", false
	}
	for i, e := range r.Command {
		if !rs.detectWord(e, words[i], cwd) {
			return nil, "", false
		}
	}
	if extra || len(words) > len(r.Command) {
		return nil, ExtraArgument, true
	}
	if reason != "" {
		return nil, reason, true
	}
	return out, "", true
}

// detectWord: one word of a detected command line against a rule's
// element. A rex.match.under path may be relative to the program's
// directory.
func (rs *Rules) detectWord(e Elem, s, cwd string) bool {
	if e.Match == "under" && !filepath.IsAbs(s) && cwd != "" {
		s = filepath.Join(cwd, s)
	}
	return rs.matchElem(e, s)
}

// CheckSavedDetected decides, at a restore, a command saved from a
// detected program under the rule it was saved by: the rule must still be
// a detect rule and build the same command (with run, the same run).
func (rs *Rules) CheckSavedDetected(command []string, cwd, rule string) Verdict {
	if rs == nil || rs.Incomplete {
		return Verdict{Reason: ConfigIncomplete}
	}
	for _, r := range rs.List {
		if r.Name != rule {
			continue
		}
		v := Verdict{Rule: r.Name}
		switch {
		case !r.Detect:
			v.Reason = NoRule
		case len(r.Run) > 0:
			if !slices.Equal(command, r.Run) {
				v.Reason = NoRule
			}
		case len(command) == 0 || command[0] != r.Program():
			v.Reason = NoRule
		default:
			built, reason, ok := rs.detectArgs(r, command[1:], cwd)
			if !ok {
				v.Reason = NoRule
			} else if reason != "" {
				v.Reason = reason
			} else if !slices.Equal(append([]string{r.Program()}, built...), command) {
				v.Reason = FlagsDiffer
			}
		}
		if v.Reason == "" && !rs.dirAllowed(r, cwd, true) {
			v.Reason = DirNotAllowed
		}
		if v.Reason == "" {
			v.Trusted, v.Command = true, command
		}
		return v
	}
	return Verdict{Reason: NoRule}
}
