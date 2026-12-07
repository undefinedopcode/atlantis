package main

// The command line: rex's commands, as far as atlantis has them, over the
// control protocol (pkg/client). Run on the server's host they reach it
// by its Unix socket, as rex does; -S reaches another.
//
//	atlantis ls | new | kill                      sessions (session ls|new|kill)
//	atlantis session inspect|rename|move
//	atlantis server status|stop|run
//	atlantis config check|reload
//	atlantis window ls|new|inspect|focus|rename|close|move
//	atlantis capture | send | send-key           (block capture|send|send-key)
//	atlantis run | split, block ls|close
//	atlantis client ls|inspect, actions, keymap
//	atlantis events | wait | api call|list|describe
//	atlantis server start|logs
//	atlantis import tmux                         a tmux session, rebuilt here
//	atlantis version
//
// Flags may come before or after a command's arguments; "--" ends them.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/undefinedopcode/atlantis/pkg/client"
)

type object = map[string]any

// A command: run gets the arguments after its name.
type command struct {
	summary string
	run     func(*cli, []string) error
	sub     map[string]*command
}

// cli is one invocation: global flags, where output goes.
type cli struct {
	server     string
	timeout    time.Duration
	autostart  bool
	verbose    bool
	clientRef  string // -C: a client, for commands about one
	wantEvents bool   // keep the connection's events (for waiting on them)
	out, err   io.Writer
	ctx        context.Context
	name       string // the command's full name, for messages
}

// exitError: an exit status of its own, the message (if any) already shown.
type exitError struct{ code int }

func (e exitError) Error() string { return "exit status " + strconv.Itoa(e.code) }

// usageError: wrong arguments; the command's usage follows.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func commands() map[string]*command {
	sessionNew := &command{summary: "make a session: new [LABEL] [-- COMMAND...]", run: cmdNew}
	sessionLs := &command{summary: "list sessions", run: cmdLs}
	sessionKill := &command{summary: "end sessions and their programs: kill SESSION...", run: cmdKill}
	capture := &command{summary: "a terminal's screen and scrollback: capture [-b BLOCK] [--format text|html|vt]", run: cmdCapture}
	send := &command{summary: "type text into a terminal: send [TEXT] (else standard input)", run: cmdSend}
	sendKey := &command{summary: "press keys in a terminal: send-key KEY... (ctrl+c, enter, f5)", run: cmdSendKey}
	return map[string]*command{
		"window": {summary: "windows", sub: map[string]*command{
			"ls":      {summary: "a session's windows (-A: every session's)", run: cmdWindowLs},
			"new":     {summary: "a window: new [-s SESSION] [LABEL] [-- COMMAND...]", run: cmdWindowNew},
			"inspect": {summary: "a window's blocks: inspect [WINDOW]", run: cmdWindowInspect},
			"focus":   {summary: "make a window active: focus WINDOW|next|prev", run: cmdWindowFocus},
			"rename":  {summary: "rename a window: rename [WINDOW] LABEL", run: cmdWindowRename},
			"close":   {summary: "close windows and their programs: close WINDOW...", run: cmdWindowClose},
			"move":    {summary: "reorder windows: move [WINDOW] (--before W | --after W | --index N)", run: cmdWindowMove},
		}},
		"capture":  capture,
		"send":     send,
		"send-key": sendKey,
		"block": {summary: "blocks (terminals)", sub: map[string]*command{
			"capture": capture, "send": send, "send-key": sendKey,
			"ls":    {summary: "a session's blocks (-w: a window's; -A: every session's)", run: cmdBlockLs},
			"close": {summary: "close terminals (their programs end): close BLOCK...", run: cmdBlockClose},
		}},
		"skill": {summary: "the guide coding agents (Claude Code, Codex, OpenCode, Pi) get for atlantis", sub: map[string]*command{
			"status": {summary: "what is installed where", run: cmdSkillStatus},
			"setup":  {summary: "install it (and Claude Code's session hook): setup [--agent NAME] [--project] [--session-naming]", run: cmdSkillSetup},
			"remove": {summary: "take it out again", run: cmdSkillRemove},
			"show":   {summary: "print the guide", run: cmdSkillShow},
			"hook":   {summary: "(Claude Code's SessionStart hook: where the agent is, and how to resume it)", run: cmdSkillHook},
		}},
		"run":   {summary: "a command in a new terminal (a window, or --split DIR beside a block): run [--wait] -- COMMAND...", run: cmdRun},
		"split": {summary: "a terminal beside a block (right, or --split DIR): split [-- COMMAND...]", run: cmdSplit},
		"client": {summary: "the clients connected", sub: map[string]*command{
			"ls":      {summary: "clients (--all: command lines too)", run: cmdClientLs},
			"inspect": {summary: "a client, its sessions and actions: inspect [CLIENT]", run: cmdClientInspect},
		}},
		"actions": {summary: "the server's actions (-C CLIENT: a client's)", run: cmdActions},
		"do":      {summary: "perform an action (init.lua's, a block's, or -C CLIENT's), or run a Lua script: do ACTION|SCRIPT.lua|-e LUA [KEY=VALUE...]", run: cmdDo},
		"open":    {summary: "open URLs and files on an app's computer, as rex open ($BROWSER): open URL|FILE...", run: cmdOpen},
		"events":  {summary: "what happens on the server, until interrupted: events [-s SESSION] [--all] [--json]", run: cmdEvents},
		"wait":    {summary: "until a block's program ends (its status), or a window or session goes: wait TARGET", run: cmdWait},
		"api": {summary: "the control API itself", sub: map[string]*command{
			"call":     {summary: "call a method: call METHOD [ARGS|@FILE|-] [-s SESSION]", run: cmdAPICall},
			"list":     {summary: "every method, block methods too", run: cmdAPIList},
			"describe": {summary: "a method's description and schemas: describe METHOD", run: cmdAPIDescribe},
		}},
		"keymap": {summary: "the keymap a client gets: keymap [--request FILE]", run: cmdKeymap},
		"import": {summary: "a tmux session as a session here: import tmux [SESSION] [-L NAME] [--kill]", run: cmdImport},
		"new":    sessionNew,
		"ls":     sessionLs,
		"kill":   sessionKill,
		"session": {summary: "sessions", sub: map[string]*command{
			"new":     sessionNew,
			"ls":      sessionLs,
			"kill":    sessionKill,
			"inspect": {summary: "a session's windows and blocks: inspect [SESSION]", run: cmdSessionInspect},
			"rename":  {summary: "rename a session: rename [SESSION] LABEL", run: cmdSessionRename},
			"move":    {summary: "reorder sessions: move [SESSION] (--before S | --after S | --index N)", run: cmdSessionMove},
		}},
		"server": {summary: "the server", sub: map[string]*command{
			"run":    {summary: "run a server in the foreground (as atlantis serve)", run: nil},
			"start":  {summary: "start a server in the background, unless one is running: start [serve's flags]", run: cmdServerStart},
			"logs":   {summary: "a background server's log: logs [-f] [-n N] [--all]", run: cmdServerLogs},
			"status": {summary: "the server's status", run: cmdServerStatus},
			"stop":   {summary: "stop the server: stop [--discard] [--if-idle]", run: cmdServerStop},
			"install": {summary: "start the server on its own, at boot (--user: at sign-in): install [--user] [--dry-run] [-- SERVER-FLAG...]",
				run: cmdServerInstall},
			"uninstall": {summary: "stop starting the server on its own: uninstall [--dry-run]", run: cmdServerUninstall},
		}},
		"config": {summary: "the configuration (init.lua)", sub: map[string]*command{
			"check":  {summary: "load a configuration and report on it: check [PATH]", run: cmdConfigCheck},
			"reload": {summary: "have the server read its configuration again", run: cmdConfigReload},
		}},
		"version": {summary: "atlantis's version, and the server's", run: cmdVersion},
		"completion": {summary: "a shell completion script: completion bash|zsh|fish", sub: map[string]*command{
			"bash": {summary: "for bash: source <(atlantis completion bash)", run: cmdCompletion("bash")},
			"zsh":  {summary: "for zsh: atlantis completion zsh > \"${fpath[1]}/_atlantis\"", run: cmdCompletion("zsh")},
			"fish": {summary: "for fish: atlantis completion fish > ~/.config/fish/completions/atlantis.fish", run: cmdCompletion("fish")},
		}},
		"help": {summary: "this", run: nil},
	}
}

// globalWithValue are the global flags that take a value, for finding the
// command among the arguments.
var globalWithValue = map[string]bool{"-S": true, "--S": true, "-server": true, "--server": true,
	"-timeout": true, "--timeout": true, "-C": true, "--C": true, "-client": true, "--client": true}

// findCommand: the index of the first argument that isn't a global flag, if
// it names a command.
func findCommand(args []string) int {
	cmds := commands()
	for i := 0; i < len(args); i++ {
		a := args[i]
		if globalWithValue[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			if strings.HasPrefix(a, "-S=") || strings.HasPrefix(a, "--server=") || strings.HasPrefix(a, "--timeout=") ||
				strings.HasPrefix(a, "-C=") || strings.HasPrefix(a, "--client=") ||
				strings.HasPrefix(a, "--autostart") || a == "-v" || a == "--verbose" {
				continue
			}
			return -1 // a server flag: atlantis --listen ...
		}
		if _, ok := cmds[a]; ok {
			return i
		}
		return -1
	}
	return -1
}

// unknownWord: the first word, global flags aside, when it is no command
// (a server flag before any word: none, serve reads the rest).
func unknownWord(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if globalWithValue[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			if strings.HasPrefix(a, "-S=") || strings.HasPrefix(a, "--server=") || strings.HasPrefix(a, "--timeout=") ||
				strings.HasPrefix(a, "-C=") || strings.HasPrefix(a, "--client=") ||
				strings.HasPrefix(a, "--autostart") || a == "-v" || a == "--verbose" {
				continue
			}
			return ""
		}
		if _, ok := commands()[a]; ok {
			return ""
		}
		return a
	}
	return ""
}

// runCLI runs the command at args[at]; the other arguments are its own and
// global flags.
func runCLI(args []string, at int) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runCLIWith(ctx, args, at, os.Stdout, os.Stderr)
}

func runCLIWith(ctx context.Context, args []string, at int, stdout, stderr io.Writer) int {
	c := &cli{timeout: 10 * time.Second, autostart: true, out: stdout, err: stderr, ctx: ctx}
	if args[at] != "server" {
		// The server the terminal it runs in is in, as Rex's CLI does; -S
		// names another. server start, stop and the rest are this host's
		// own server's, so stopping one can't stop another.
		c.server = os.Getenv("REX_SERVER")
	}
	cmd := commands()[args[at]]
	rest := append(append([]string{}, args[:at]...), args[at+1:]...)
	c.name = args[at]
	for cmd.sub != nil {
		i := firstWord(rest)
		if i < 0 {
			c.subUsage(cmd)
			return 2
		}
		sub := cmd.sub[rest[i]]
		if sub == nil {
			fmt.Fprintf(c.err, "atlantis %s: no command %q\n", c.name, rest[i])
			c.subUsage(cmd)
			return 2
		}
		c.name += " " + rest[i]
		rest = append(append([]string{}, rest[:i]...), rest[i+1:]...)
		cmd = sub
	}
	switch c.name {
	case "help":
		c.help()
		return 0
	case "server run":
		serve(rest)
		return 0
	}
	err := cmd.run(c, rest)
	var ee exitError
	var ue usageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		return ee.code
	case errors.As(err, &ue):
		fmt.Fprintf(c.err, "atlantis %s: %s\n", c.name, ue.msg)
		return 2
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, context.Canceled):
		return 130
	}
	fmt.Fprintf(c.err, "atlantis %s: %v\n", c.name, err)
	return 1
}

// firstWord: the first argument that isn't a flag (nor a global flag's value).
func firstWord(args []string) int {
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			return -1
		}
		if globalWithValue[args[i]] {
			i++
			continue
		}
		if !strings.HasPrefix(args[i], "-") {
			return i
		}
	}
	return -1
}

func (c *cli) help() {
	fmt.Fprintln(c.out, "atlantis: a Rex server, and its command line.")
	fmt.Fprintln(c.out, "\n  atlantis [serve] [flags]          run the server (atlantis serve --help)")
	fmt.Fprintln(c.out, "  atlantis dial-stdio [-S SOCKET]   relay stdio to the server, for ssh clients")
	cmds := commands()
	names := make([]string, 0, len(cmds))
	for n := range cmds {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		cmd := cmds[n]
		if cmd.sub == nil {
			fmt.Fprintf(c.out, "  atlantis %-24s %s\n", n, cmd.summary)
			continue
		}
		subs := make([]string, 0, len(cmd.sub))
		for s := range cmd.sub {
			subs = append(subs, s)
		}
		sort.Strings(subs)
		for _, s := range subs {
			fmt.Fprintf(c.out, "  atlantis %-24s %s\n", n+" "+s, cmd.sub[s].summary)
		}
	}
	fmt.Fprintln(c.out, "\nGlobal flags: -S, --server SERVER (unix:///path, ws://host:port, wss://host, host:port;")
	fmt.Fprintln(c.out, "  default $REX_SERVER, the server of the terminal it runs in, else this host's socket;")
	fmt.Fprintln(c.out, "  server's own commands: this host's), --timeout DURATION (10s), --autostart (true: start a")
	fmt.Fprintln(c.out, "  server if none is running here), -C CLIENT, -v. Inside a session, SESSION, WINDOW")
	fmt.Fprintln(c.out, "  and BLOCK default to where it runs.")
}

func (c *cli) subUsage(cmd *command) {
	subs := make([]string, 0, len(cmd.sub))
	for s := range cmd.sub {
		subs = append(subs, s)
	}
	sort.Strings(subs)
	fmt.Fprintf(c.err, "usage:\n")
	for _, s := range subs {
		fmt.Fprintf(c.err, "  atlantis %s %-10s %s\n", c.name, s, cmd.sub[s].summary)
	}
}

// flags makes a command's flag set, with the global flags in it.
func (c *cli) flags(usage string) *flag.FlagSet {
	fs := flag.NewFlagSet("atlantis "+c.name, flag.ContinueOnError)
	fs.SetOutput(c.err)
	fs.StringVar(&c.server, "S", c.server, "the server (default $REX_SERVER, the one this terminal is in, else this host's socket)")
	fs.StringVar(&c.server, "server", c.server, "the server")
	fs.DurationVar(&c.timeout, "timeout", c.timeout, "for connecting and each request")
	fs.BoolVar(&c.autostart, "autostart", c.autostart, "start a local server if none is running")
	fs.BoolVar(&c.verbose, "v", c.verbose, "say more")
	fs.BoolVar(&c.verbose, "verbose", c.verbose, "say more")
	fs.StringVar(&c.clientRef, "C", c.clientRef, "a client (id, label or name), for commands about one")
	fs.StringVar(&c.clientRef, "client", c.clientRef, "a client")
	fs.Usage = func() {
		fmt.Fprintf(c.err, "usage: atlantis %s %s\n", c.name, usage)
		fs.PrintDefaults()
	}
	return fs
}

// parse reads flags wherever they are among the arguments; it returns the
// other arguments, and those after "--" (nil if there is no "--").
func parse(fs *flag.FlagSet, args []string) (words, rest []string, err error) {
	var flags []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append([]string{}, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			words = append(words, a)
			continue
		}
		flags = append(flags, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") {
			continue
		}
		if f := fs.Lookup(name); f != nil && !isBoolFlag(f) && i+1 < len(args) {
			flags = append(flags, args[i+1])
			i++
		}
	}
	if err := fs.Parse(flags); err != nil {
		return nil, nil, err
	}
	return words, rest, nil
}

func isBoolFlag(f *flag.Flag) bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

// connect reaches the server; with no server here, one is started unless
// -autostart=false or start is false.
func (c *cli) connect(start bool) (*client.Conn, error) {
	ep, err := client.ParseEndpoint(c.server, defaultSocket())
	if err != nil {
		return nil, err
	}
	opts := client.Options{Timeout: c.timeout, TailnetVia: defaultSocket()}
	if c.wantEvents {
		opts.Events = 4096
	}
	conn, err := client.Dial(c.ctx, ep, opts)
	var de *client.DialError
	if err == nil || !start || !c.autostart || c.server != "" || !errors.As(err, &de) {
		return conn, err
	}
	if c.verbose {
		fmt.Fprintf(c.err, "atlantis: no server at %s (%v); starting one\n", ep, err)
	}
	if err := startServer(ep.Socket); err != nil {
		return nil, fmt.Errorf("starting a server: %w", err)
	}
	if nc, err := waitDial(ep.Socket, 10*time.Second); err != nil {
		return nil, fmt.Errorf("the server started didn't answer: %w", err)
	} else {
		nc.Close()
	}
	fmt.Fprintf(c.err, "atlantis: started a server (its log: %s/server.log)\n", defaultStateDir())
	return client.Dial(c.ctx, ep, opts)
}

func (c *cli) env(name string) string { return os.Getenv(name) }

func (c *cli) call(conn *client.Conn, method string, payload object) (object, error) {
	r, err := conn.Call(c.ctx, method, payload)
	if err != nil && c.verbose {
		fmt.Fprintf(c.err, "atlantis: %s: %v\n", method, err)
	}
	return r, err
}

func (c *cli) printJSON(v any) error {
	enc := json.NewEncoder(c.out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (c *cli) table() *tabwriter.Writer {
	return tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
}

// ---- Sessions by reference. -------------------------------------------------

type sessionRef struct {
	ID    string
	Label string
	Index int // 1-based, in the server's order
}

func listSessions(c *cli, conn *client.Conn) ([]sessionRef, error) {
	r, err := c.call(conn, "session.list", nil)
	if err != nil {
		return nil, err
	}
	var out []sessionRef
	list, _ := r["sessions"].([]any)
	for i, raw := range list {
		o, _ := raw.(map[string]any)
		out = append(out, sessionRef{ID: str(o, "session_id"), Label: str(o, "label"), Index: i + 1})
	}
	return out, nil
}

// resolveSession finds a session by id, label, position (1-based) or a
// unique start or end of its id. Empty: the one this runs in ($REX_SESSION),
// else the only one.
func resolveSession(sessions []sessionRef, ref string) (sessionRef, error) {
	if ref == "" {
		if env := os.Getenv("REX_SESSION"); env != "" {
			for _, s := range sessions {
				if s.ID == env {
					return s, nil
				}
			}
		}
		switch len(sessions) {
		case 0:
			return sessionRef{}, errors.New("there are no sessions")
		case 1:
			return sessions[0], nil
		}
		return sessionRef{}, usageError{fmt.Sprintf("which session? there are %d (atlantis ls)", len(sessions))}
	}
	return resolveRef("session", sessions, ref)
}

// resolveRef finds an item by id (whole, or without its "kind:" prefix),
// label, position (1-based) or a unique start or end of its id.
func resolveRef(kind string, items []sessionRef, ref string) (sessionRef, error) {
	for _, s := range items {
		if s.ID == ref || s.ID == kind+":"+ref {
			return s, nil
		}
	}
	var byLabel []sessionRef
	for _, s := range items {
		if s.Label == ref {
			byLabel = append(byLabel, s)
		}
	}
	if len(byLabel) == 1 {
		return byLabel[0], nil
	}
	if len(byLabel) > 1 {
		return sessionRef{}, fmt.Errorf("%d %ss are called %q: give an id", len(byLabel), kind, ref)
	}
	if n, err := strconv.Atoi(ref); err == nil {
		if n >= 1 && n <= len(items) {
			return items[n-1], nil
		}
		return sessionRef{}, fmt.Errorf("there is no %s %d (there are %d)", kind, n, len(items))
	}
	var byID []sessionRef
	for _, s := range items {
		_, hex, _ := strings.Cut(s.ID, ":")
		if ref != "" && (strings.HasPrefix(hex, ref) || strings.HasSuffix(hex, ref)) {
			byID = append(byID, s)
		}
	}
	switch len(byID) {
	case 1:
		return byID[0], nil
	case 0:
		return sessionRef{}, &client.Error{Code: kind + "_not_found", Message: fmt.Sprintf("no %s %q", kind, ref)}
	}
	return sessionRef{}, fmt.Errorf("%q could be any of %d %ss", ref, len(byID), kind)
}

// shortID: an id's first eight hex digits, as the list shows them.
func shortID(id string) string {
	_, hex, ok := strings.Cut(id, ":")
	if !ok {
		hex = id
	}
	if len(hex) > 8 {
		return hex[:8]
	}
	return hex
}

func str(o map[string]any, k string) string { v, _ := o[k].(string); return v }

func list(o map[string]any, k string) []map[string]any {
	raw, _ := o[k].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, v := range raw {
		if m, ok := v.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// viewBlocks: a view's windows, each with its blocks (every layer's).
func viewBlocks(view object) (windows []object, blocks map[string][]object) {
	blocks = map[string][]object{}
	for _, w := range list(view, "windows") {
		windows = append(windows, w)
		for _, l := range list(w, "layers") {
			blocks[str(w, "window_id")] = append(blocks[str(w, "window_id")], list(l, "blocks")...)
		}
	}
	return windows, blocks
}
