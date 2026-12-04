package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/pkg/client"
)

// Shell completion. "atlantis completion bash|zsh|fish" prints a script
// that, as the user types, runs "atlantis __complete WORD... CURRENT": the
// words after the command's name, the last the one being completed. It
// prints candidates, a line each ("value<TAB>description"), or one line
// asking the shell for its own: ":files" or ":commands" (the word after
// "--").
//
// Commands and subcommands come from the command table; a command's flags
// from its own flag set (it is run with -h, into a buffer); names of
// sessions, windows, blocks and clients from the server (target.complete,
// so they are what target.resolve takes), asked with a short timeout and
// never starting one.

// What a command's positional arguments name.
var positionalKinds = map[string][]string{
	"kill": {"session"}, "session inspect": {"session"}, "session rename": {"session"}, "session move": {"session"},
	"session kill":   {"session"},
	"window inspect": {"window"}, "window focus": {"window"}, "window close": {"window"}, "window rename": {"window"},
	"window move": {"window"},
	"wait":        {"block", "window", "session"}, "block close": {"block"}, "client inspect": {"client"},
}

// Flag values: names (kinds), fixed words, or the shell's files.
var flagValueKinds = map[string][]string{
	"s": {"session"}, "session": {"session"}, "w": {"window"}, "window": {"window"},
	"b": {"block"}, "block": {"block"}, "C": {"client"}, "client": {"client"},
}

var flagValueWords = map[string][]string{
	"split": {"right", "left", "above", "below"}, "format": {"text", "html", "vt"},
	"agent": {"claude", "codex", "opencode", "pi"}, "action": {"press", "release", "repeat"},
}

var flagValueFiles = map[string]bool{"cwd": true, "request": true, "state-dir": true, "config": true,
	"socket": true, "shell": true}

// globalFlags: those every command takes; true if it takes a value.
var globalFlags = map[string]bool{"S": true, "server": true, "timeout": true, "C": true, "client": true,
	"autostart": false, "v": false, "verbose": false, "h": false, "help": false}

// serveFlags: atlantis serve's, for server start (whose -h would exit).
var serveFlags = map[string]bool{"listen": true, "socket": true, "allow-anonymous": false, "shell": true,
	"restore": false, "program-resume": false, "config": true, "state-dir": true, "tailscale": false,
	"tailscale-hostname": true, "tailscale-members": false, "tailscale-outbound": false, "log-max-size": true, "json": false,
	"extra-listen": true, "tls-cert": true, "tls-key": true, "accounts": true, "authorized-keys": true, "trusted-user-ca-keys": true, "revoked-keys": true, "proxy-listen": true, "auth-proxy": true, "oidc": true, "no-fs": false, "trace": true}

type flagInfo struct {
	takesValue bool
	usage      string
}

// commandFlags: a command's flags, from its -h.
func commandFlags(path []string) map[string]flagInfo {
	out := map[string]flagInfo{}
	if key := strings.Join(path, " "); key == "server start" || key == "server run" { // -h would exit
		for n, v := range serveFlags {
			out[n] = flagInfo{takesValue: v}
		}
		return out
	}
	if strings.Join(path, " ") == "skill hook" { // no flags, and -h would run it
		return out
	}
	var errBuf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	args := append(append([]string{}, path...), "-h")
	runCLIWith(ctx, args, 0, io.Discard, &errBuf)
	lines := strings.Split(errBuf.String(), "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "  -") {
			continue
		}
		head, desc, inline := strings.Cut(line, "\t")
		fields := strings.Fields(head)
		name := strings.TrimPrefix(fields[0], "-")
		if !inline && i+1 < len(lines) {
			desc = strings.TrimSpace(lines[i+1])
		}
		out[name] = flagInfo{takesValue: len(fields) > 1, usage: strings.TrimSpace(desc)}
	}
	return out
}

func flagSpelling(name string) string {
	if len(name) == 1 {
		return "-" + name
	}
	return "--" + name
}

// completeWords: the candidates for the last of words.
func completeWords(words []string) []string {
	if len(words) == 0 {
		words = []string{""}
	}
	cur, prev := words[len(words)-1], words[:len(words)-1]
	cur = strings.TrimLeft(cur, `'"`) // an opening quote: what is in it
	server := ""
	// The command path, and where its own arguments start.
	var path []string
	var cmd *command
	cmds := commands()
	i := 0
	for ; i < len(prev); i++ {
		a := prev[i]
		if strings.HasPrefix(a, "-") {
			name, value, hasValue := strings.Cut(strings.TrimLeft(a, "-"), "=")
			if (name == "S" || name == "server") && hasValue {
				server = value
			}
			if globalFlags[name] && !hasValue && i+1 < len(prev) {
				if name == "S" || name == "server" {
					server = prev[i+1]
				}
				i++
			}
			continue
		}
		var next *command
		if cmd == nil {
			next = cmds[a]
		} else if cmd.sub != nil {
			next = cmd.sub[a]
		} else {
			break // the command's own arguments
		}
		if next == nil {
			return nil
		}
		cmd, path = next, append(path, a)
		if cmd.sub == nil {
			i++
			break
		}
	}
	// Still choosing a command (or subcommand).
	if cmd == nil || cmd.sub != nil {
		if strings.HasPrefix(cur, "-") {
			return matchFlags(cur, globalFlagInfo())
		}
		table := cmds
		if cmd != nil {
			table = cmd.sub
		}
		var out []string
		for name, c := range table {
			if strings.HasPrefix(name, cur) && !strings.HasPrefix(c.summary, "(") {
				out = append(out, name+"\t"+c.summary)
			}
		}
		sort.Strings(out)
		return out
	}
	key := strings.Join(path, " ")
	if key == "help" {
		return nil
	}
	if key == "completion" {
		return nil
	}
	flags := commandFlags(path)
	// The command's own arguments: flags (and their values), positionals,
	// "--".
	positional, scope := 0, map[string]string{}
	lastFlag := ""
	for ; i < len(prev); i++ {
		a := prev[i]
		lastFlag = ""
		if a == "--" {
			if i == len(prev)-1 {
				return []string{":commands"}
			}
			return []string{":files"}
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			name, value, hasValue := strings.Cut(strings.TrimLeft(a, "-"), "=")
			if hasValue {
				scope[name] = value
				continue
			}
			if f, ok := flags[name]; ok && f.takesValue || globalFlags[name] {
				if i+1 < len(prev) {
					scope[name] = prev[i+1]
					i++
				} else {
					lastFlag = name
				}
			}
			continue
		}
		positional++
	}
	c := &cli{server: server, timeout: time.Second, ctx: context.Background(), out: io.Discard, err: io.Discard}
	if lastFlag != "" {
		switch {
		case flagValueKinds[lastFlag] != nil:
			return c.completeNames(flagValueKinds[lastFlag], cur, scope)
		case flagValueWords[lastFlag] != nil:
			var out []string
			for _, w := range flagValueWords[lastFlag] {
				if strings.HasPrefix(w, cur) {
					out = append(out, w)
				}
			}
			return out
		case flagValueFiles[lastFlag]:
			return []string{":files"}
		}
		return nil
	}
	if strings.HasPrefix(cur, "-") {
		return matchFlags(cur, flags)
	}
	switch key {
	case "api call", "api describe":
		if positional == 0 {
			return c.completeMethods(cur)
		}
		return nil
	case "session rename", "window rename":
		if positional > 0 {
			return nil
		}
	}
	if kinds := positionalKinds[key]; kinds != nil {
		return c.completeNames(kinds, cur, scope)
	}
	return nil
}

func globalFlagInfo() map[string]flagInfo {
	out := map[string]flagInfo{}
	for n, v := range globalFlags {
		out[n] = flagInfo{takesValue: v}
	}
	return out
}

func matchFlags(cur string, flags map[string]flagInfo) []string {
	var out []string
	for name, f := range flags {
		if name == "h" || name == "help" {
			continue
		}
		s := flagSpelling(name)
		if strings.HasPrefix(s, cur) {
			out = append(out, s+"\t"+f.usage)
		}
	}
	sort.Strings(out)
	return out
}

// completeNames: target.complete for kinds, scoped by -s / -w given.
func (c *cli) completeNames(kinds []string, prefix string, given map[string]string) []string {
	ep, err := client.ParseEndpoint(c.server, defaultSocket())
	if err != nil {
		return nil
	}
	conn, err := client.Dial(c.ctx, ep, client.Options{Timeout: c.timeout, TailnetVia: defaultSocket()})
	if err != nil {
		return nil
	}
	defer conn.Close()
	// "block:3f…": whole ids, of the targets whose ids start so.
	whole := strings.Contains(prefix, ":")
	payload := object{"kinds": kinds, "prefix": prefix}
	if whole {
		payload["prefix"] = ""
	}
	scope := object{}
	session := first2(given["s"], given["session"])
	window := first2(given["w"], given["window"])
	if session != "" && kinds[0] != "session" && kinds[0] != "client" {
		scope["session"] = session
	} else if session == "" && kinds[0] != "session" && kinds[0] != "client" && len(kinds) < 3 {
		if env := c.env("REX_SESSION"); env != "" {
			payload["context"] = object{"session_id": env}
		}
	}
	if window != "" && kinds[0] == "block" && len(kinds) == 1 {
		scope["window"] = window
		if scope["session"] == nil {
			scope["session"] = ""
			if env := c.env("REX_SESSION"); env != "" {
				payload["context"] = object{"session_id": env}
			}
		}
	}
	if len(scope) > 0 {
		payload["scope"] = scope
	}
	r, err := conn.CallTimeout(c.ctx, "target.complete", payload, c.timeout)
	if err != nil {
		return nil
	}
	if whole {
		var out []string
		seen := map[string]bool{}
		for _, comp := range list(r, "completions") {
			t := asObject(comp["target"])
			id := str(t, str(t, "kind")+"_id")
			if strings.HasPrefix(id, prefix) && !seen[id] {
				seen[id] = true
				out = append(out, id+"\t"+str(t, "kind")+" "+strconv.Quote(str(t, "label")))
			}
		}
		return out
	}
	// A label more than one target has would be refused: leave it out.
	count := map[string]int{}
	for _, comp := range list(r, "completions") {
		count[strings.ToLower(str(comp, "value"))]++
	}
	var out []string
	seen := map[string]bool{}
	for _, comp := range list(r, "completions") {
		value := str(comp, "value")
		if seen[value] || strings.ContainsAny(value, "\t\n") || count[strings.ToLower(value)] > 1 {
			continue
		}
		seen[value] = true
		t := asObject(comp["target"])
		kind := str(t, "kind")
		desc := kind + " " + shortID(str(t, kind+"_id"))
		if str(comp, "form") != "label" && str(t, "label") != "" {
			desc = kind + " " + fmt.Sprintf("%q", str(t, "label"))
		}
		if w := str(t, "where"); w != "" {
			desc += " (" + w + ")"
		}
		out = append(out, value+"\t"+desc)
	}
	return out
}

func first2(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// completeMethods: the catalogue's method names (block methods too).
func (c *cli) completeMethods(prefix string) []string {
	c.autostart = false
	methods, err := c.catalogue()
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range methods {
		if n := str(m, "name"); strings.HasPrefix(n, prefix) {
			desc := str(m, "description")
			if i := strings.IndexAny(desc, ".\n"); i > 0 {
				desc = desc[:i]
			}
			out = append(out, n+"\t"+desc)
		}
	}
	return out
}

// __complete: the scripts' callback.
func completeMain(args []string, stdout io.Writer) int {
	for _, line := range completeWords(args) {
		fmt.Fprintln(stdout, line)
	}
	return 0
}

// completion SHELL: the script.
func cmdCompletion(shell string) func(c *cli, args []string) error {
	return func(c *cli, args []string) error {
		fs := c.flags("")
		if words, _, err := parse(fs, args); err != nil {
			return err
		} else if len(words) > 0 {
			return usageError{"completion " + shell + " takes no arguments"}
		}
		_, err := io.WriteString(c.out, strings.ReplaceAll(completionScripts[shell], "@NAME@", "atlantis"))
		return err
	}
}

var completionScripts = map[string]string{
	"bash": `# atlantis completion for bash: source <(atlantis completion bash)
_atlantis_complete() {
    local i w n words=() line out IFS=$'\n' piece="${COMP_WORDS[COMP_CWORD]}"
    # bash splits words at : and = too (ids and --flag=value have them):
    # put those pieces back together.
    for ((i = 1; i <= COMP_CWORD; i++)); do
        w="${COMP_WORDS[i]}"
        n=${#words[@]}
        if ((n > 0)) && [[ "$w" == [:=] || "${words[n-1]}" == *[:=] ]]; then
            words[n-1]+="$w"
        else
            words+=("$w")
        fi
    done
    [[ "$piece" == [:=] ]] && piece=""
    out=$(@NAME@ __complete "${words[@]}" 2>/dev/null) || return
    case "$out" in
    :files) COMPREPLY=($(compgen -f -- "$piece")); compopt -o filenames 2>/dev/null; return ;;
    :commands) COMPREPLY=($(compgen -c -- "$piece")); return ;;
    esac
    # bash replaces only the piece after its last break.
    local word="${words[${#words[@]}-1]}"
    local trim="${word%"$piece"}"
    COMPREPLY=()
    for line in $out; do
        line="${line%%$'\t'*}"
        line="${line#"$trim"}"
        [[ "$line" == *" "* ]] && line=$(printf '%q' "$line")
        COMPREPLY+=("$line")
    done
}
complete -F _atlantis_complete @NAME@
`,
	"zsh": `#compdef @NAME@
# atlantis completion for zsh: atlantis completion zsh > "${fpath[1]}/_atlantis"
# (or, for this shell only: source <(atlantis completion zsh))
_atlantis() {
    local -a lines items
    local line
    lines=("${(@f)$(@NAME@ __complete "${(@)words[2,CURRENT]}" 2>/dev/null)}")
    case "$lines[1]" in
    :files) _files; return ;;
    :commands) _command_names -e; return ;;
    esac
    for line in "${lines[@]}"; do
        [[ -z "$line" ]] && continue
        if [[ "$line" == *$'\t'* ]]; then
            items+=("${${line%%$'\t'*}//:/\\:}:${line#*$'\t'}")
        else
            items+=("${line//:/\\:}")
        fi
    done
    (( $#items )) && _describe -t values '@NAME@' items
}
if [[ "${zsh_eval_context[-1]}" == loadautofunc ]]; then
    _atlantis "$@"
else
    compdef _atlantis @NAME@
fi
`,
	"fish": `# atlantis completion for fish: atlantis completion fish > ~/.config/fish/completions/atlantis.fish
function __atlantis_complete
    set -l words (commandline -opc) (commandline -ct)
    set -e words[1]
    set -l out (@NAME@ __complete $words 2>/dev/null)
    switch "$out[1]"
        case ':files'
            __fish_complete_path (commandline -ct)
        case ':commands'
            complete -C (commandline -ct)
        case '*'
            printf '%s\n' $out
    end
end
complete -c @NAME@ -f -a '(__atlantis_complete)'
`,
}
