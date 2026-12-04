package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/internal/accounts"
	"github.com/undefinedopcode/atlantis/internal/server"
	"github.com/undefinedopcode/atlantis/pkg/client"
	"github.com/undefinedopcode/atlantis/pkg/config"
	"github.com/undefinedopcode/atlantis/pkg/resume"
)

// server status
func cmdServerStatus(c *cli, args []string) error {
	fs := c.flags("[--json]")
	asJSON := fs.Bool("json", false, "as JSON")
	if words, _, err := parse(fs, args); err != nil {
		return err
	} else if len(words) > 0 {
		return usageError{"status takes no arguments"}
	}
	conn, err := c.connect(false)
	if err != nil {
		return err
	}
	defer conn.Close()
	st, err := c.call(conn, "server.status", nil)
	if err != nil {
		return err
	}
	if *asJSON {
		return c.printJSON(st)
	}
	tw := c.table()
	fmt.Fprintf(tw, "server\t%s %s (pid %s)\n", str(st, "server"), str(st, "version"), num(st["pid"]))
	if t, err := time.Parse(time.RFC3339Nano, str(st, "started_at")); err == nil {
		fmt.Fprintf(tw, "started\t%s (%s ago)\n", t.Local().Format("2006-01-02 15:04:05"), time.Since(t).Round(time.Second))
	}
	fmt.Fprintf(tw, "sessions\t%s\n", num(st["session_count"]))
	fmt.Fprintf(tw, "host id\t%s\n", str(st, "host_id"))
	cfg := asObject(st["config"])
	cfgLine := str(cfg, "path")
	if cfg["exists"] == false {
		cfgLine += " (none there)"
	}
	if e := str(cfg, "error"); e != "" {
		cfgLine += "\n\t  error: " + e
	}
	fmt.Fprintf(tw, "config\t%s\n", cfgLine)
	if ts := asObject(st["tailscale"]); ts != nil {
		line := str(ts, "state")
		if line == "" {
			line = "off"
		}
		if name := str(ts, "dns_name"); name != "" {
			line += ", " + name
		}
		if out, _ := ts["outbound"].(bool); out {
			line += ", outbound"
		}
		if url := str(ts, "auth_url"); url != "" {
			line += ", log in at " + url
		}
		fmt.Fprintf(tw, "tailscale\t%s\n", line)
	}
	for _, raw := range asList(st["listeners"]) {
		l := asObject(raw)
		line := str(l, "endpoint")
		if l["primary"] == true {
			line += " (primary)"
		}
		if t := asObject(l["tls"]); t != nil {
			line += fmt.Sprintf("\n\t  certificate until %s, SHA-256 %s", str(t, "not_after"), str(t, "sha256"))
		}
		fmt.Fprintf(tw, "listening\t%s\n", line)
	}
	fmt.Fprintf(tw, "endpoint\t%s\n", endpointText(c))
	return tw.Flush()
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

// num shows a JSON number as it was meant: 2170863, not 2.170863e+06.
func num(v any) string {
	if f, ok := v.(float64); ok && f == float64(int64(f)) {
		return strconv.FormatInt(int64(f), 10)
	}
	return fmt.Sprint(v)
}

func endpointText(c *cli) string {
	ep, err := client.ParseEndpoint(c.server, defaultSocket())
	if err != nil {
		return c.server
	}
	return ep.String()
}

// server stop [--discard] [--if-idle]
func cmdServerStop(c *cli, args []string) error {
	fs := c.flags("[--discard] [--if-idle] [--state-dir DIR]")
	discard := fs.Bool("discard", false, "end the sessions for good: none kept for the next start")
	ifIdle := fs.Bool("if-idle", false, "only if there are no sessions and no other clients (else exit 1)")
	stateDir := fs.String("state-dir", defaultStateDir(), "with --discard and no server running: whose saved sessions")
	if words, _, err := parse(fs, args); err != nil {
		return err
	} else if len(words) > 0 {
		return usageError{"stop takes no arguments"}
	}
	conn, err := c.connect(false)
	if err != nil {
		ep, _ := client.ParseEndpoint(c.server, defaultSocket())
		var de *client.DialError
		if !errors.As(err, &de) || ep.Socket == "" {
			return err
		}
		// Nothing running here. --discard still means the saved sessions go.
		if *discard {
			path := filepath.Join(*stateDir, "sessions.json")
			if err := os.Remove(path); err == nil {
				fmt.Fprintf(c.err, "no server running; discarded the saved sessions (%s)\n", path)
				return nil
			} else if !os.IsNotExist(err) {
				return err
			}
		}
		fmt.Fprintln(c.err, "no server running")
		return nil
	}
	defer conn.Close()
	payload := object{}
	if *discard {
		payload["discard"] = true
	}
	if *ifIdle {
		payload["if_idle"] = true
	}
	if _, err := c.call(conn, "server.stop", payload); err != nil {
		if *ifIdle && client.Code(err) == "conflict" {
			fmt.Fprintf(c.err, "not stopped: %s\n", err.(*client.Error).Message)
			return exitError{1}
		}
		return err
	}
	// Gone when it closes this connection.
	select {
	case <-conn.Done():
	case <-time.After(c.timeout):
		return fmt.Errorf("the server didn't stop within %s", c.timeout)
	case <-c.ctx.Done():
		return c.ctx.Err()
	}
	if c.verbose {
		fmt.Fprintln(c.err, "stopped")
	}
	return nil
}

// config check [PATH]: load it here, as the server would.
func cmdConfigCheck(c *cli, args []string) error {
	fs := c.flags("[PATH] [--accounts FILE] [--json]")
	asJSON := fs.Bool("json", false, "as JSON")
	accountsPath := fs.String("accounts", "", "the accounts file (default: accounts.jsonc beside the configuration)")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) > 1 {
		return usageError{"one file"}
	}
	path := config.DefaultPath()
	if len(words) == 1 {
		if path, err = filepath.Abs(words[0]); err != nil {
			return err
		}
	}
	var logs []string
	cfg := config.Load(path, func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	defer cfg.Close()
	actions := []any{}
	for _, a := range cfg.Actions {
		actions = append(actions, a.Record)
	}
	report := object{"path": cfg.Path, "exists": cfg.Exists, "hash": cfg.Hash, "actions": actions,
		"bindings": nonNil(cfg.Bindings), "removals": nonNil(cfg.Removals), "modes": nonNil(cfg.Modes),
		"hosts": len(cfg.Hosts), "diagnostics": nonNil(cfg.Diagnostics)}
	if cfg.Err != nil {
		report["error"] = cfg.Err.Error()
	} else {
		rules, off := resumeRulesReport(cfg.Resume)
		report["resume_rules"], report["resume_rules_omitted"] = rules, off
	}
	if *accountsPath == "" {
		*accountsPath = filepath.Join(filepath.Dir(path), "accounts.jsonc")
	}
	acc, accErr := checkAccounts(*accountsPath)
	report["accounts"] = acc
	if *asJSON {
		if err := c.printJSON(report); err != nil {
			return err
		}
	} else {
		printConfigReport(c, cfg)
		printAccountsReport(c, acc)
	}
	if cfg.Err != nil || accErr != nil {
		return exitError{1}
	}
	return nil
}

// checkAccounts loads an accounts file and says who may use this user's
// account through it.
func checkAccounts(path string) (object, error) {
	r := object{"path": path, "exists": false}
	p, err := accounts.Load(path)
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil
	}
	r["exists"] = true
	if err != nil {
		r["error"] = err.Error()
		return r, err
	}
	name, uid := strconv.Itoa(os.Getuid()), os.Getuid()
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	who := []any{}
	for _, s := range p.Who(name, uid) {
		who = append(who, s)
	}
	r["account"], r["principals"] = name, who
	return r, nil
}

func printAccountsReport(c *cli, r object) {
	path := str(r, "path")
	switch {
	case r["exists"] != true:
		fmt.Fprintf(c.out, "%s: no file (callers are let in by how they connect: docs/identity.md)\n", path)
	case r["error"] != nil:
		fmt.Fprintf(c.out, "%s: error: %v\n", path, r["error"])
	default:
		who, _ := r["principals"].([]any)
		fmt.Fprintf(c.out, "%s: ok\n", path)
		if len(who) == 0 {
			fmt.Fprintf(c.out, "  nobody may use %s from other machines (its own user on the socket always may)\n", str(r, "account"))
			return
		}
		fmt.Fprintf(c.out, "  %s may be used by:", str(r, "account"))
		for _, w := range who {
			fmt.Fprintf(c.out, " %v", w)
		}
		fmt.Fprintln(c.out)
	}
}

func nonNil(v []any) []any {
	if v == nil {
		return []any{}
	}
	return v
}

func printConfigReport(c *cli, cfg *config.Config) {
	if !cfg.Exists {
		fmt.Fprintf(c.out, "%s: no file (an empty configuration)\n", cfg.Path)
		printResumeRules(c, cfg.Resume)
		return
	}
	if cfg.Err != nil {
		fmt.Fprintf(c.out, "%s: error: %v\n", cfg.Path, cfg.Err)
		return
	}
	fmt.Fprintf(c.out, "%s: ok\n", cfg.Path)
	defer printResumeRules(c, cfg.Resume)
	fmt.Fprintf(c.out, "  %d action(s), %d binding(s), %d unbinding(s), %d mode(s), %d host(s)\n",
		len(cfg.Actions), len(cfg.Bindings), len(cfg.Removals), len(cfg.Modes), len(cfg.Hosts))
	for _, a := range cfg.Actions {
		name, title := str(a.Record, "name"), str(a.Record, "title")
		fmt.Fprintf(c.out, "  action  %s", name)
		if title != "" && title != name {
			fmt.Fprintf(c.out, "  (%s)", title)
		}
		fmt.Fprintln(c.out)
	}
	for _, raw := range cfg.Bindings {
		b := asObject(raw)
		keys, _ := b["keys"].([]any)
		text := ""
		for i, k := range keys {
			if i > 0 {
				text += " "
			}
			text += fmt.Sprint(k)
		}
		if m := str(b, "mode"); m != "" {
			text = m + "/" + text
		}
		fmt.Fprintf(c.out, "  bind    %-20s %s\n", text, str(b, "action"))
	}
	printDiagnostics(c, cfg.Diagnostics)
}

// resumeRulesReport: the program resume rules in force and those not, for
// --json.
func resumeRulesReport(rs *resume.Rules) ([]any, []any) {
	rules, off := []any{}, []any{}
	if rs == nil {
		return rules, off
	}
	for _, r := range rs.List {
		o := object{"name": r.Name, "command": r.CommandText(), "source": r.Source}
		if len(r.Dirs) > 0 {
			o["dir"] = r.Dirs
		}
		if len(r.Except) > 0 {
			o["except"] = r.Except
		}
		if kept := r.KeptEnv(); len(kept) > 0 {
			o["kept_env"] = kept
		}
		if r.HasFlag {
			flags := object{}
			for name, f := range r.Flags {
				fo := object{"action": map[bool]string{true: "keep", false: "drop"}[f.Keep]}
				if f.Values != "" {
					fo["values"] = f.Values
				}
				flags[name] = fo
			}
			o["flags"] = flags
		}
		if len(r.Changes) > 0 {
			o["changes"] = r.Changes
		}
		rules = append(rules, o)
	}
	for _, s := range rs.Off {
		off = append(off, s)
	}
	return rules, off
}

// printResumeRules: which programs a restored terminal may start again.
func printResumeRules(c *cli, rs *resume.Rules) {
	if rs == nil {
		return
	}
	fmt.Fprintf(c.out, "resume rules: %d\n", len(rs.List))
	for _, r := range rs.List {
		where := r.Source
		if where != "built in" {
			where = filepath.Base(where)
		}
		fmt.Fprintf(c.out, "  %s (%s)\n    command: %s\n", r.Name, where, r.CommandText())
		if len(r.Dirs) > 0 {
			fmt.Fprintf(c.out, "    dir: %s\n", strings.Join(r.Dirs, ", "))
		}
		if len(r.Except) > 0 {
			fmt.Fprintf(c.out, "    except: %s\n", strings.Join(r.Except, ", "))
		}
		if kept := r.KeptEnv(); len(kept) > 0 {
			fmt.Fprintf(c.out, "    env: keeps %s\n", strings.Join(kept, ", "))
		}
		if r.HasFlag {
			kept, dropped := r.FlagCounts()
			fmt.Fprintf(c.out, "    flags: %d kept, %d dropped\n", kept, dropped)
		}
		if r.Detect {
			fmt.Fprintln(c.out, "    detect: the foreground program, also when it doesn't report")
		}
		if len(r.Run) > 0 {
			fmt.Fprintf(c.out, "    run: %s\n", strings.Join(r.Run, " "))
		}
		for _, ch := range r.Changes {
			fmt.Fprintf(c.out, "      %s\n", ch)
		}
	}
	if len(rs.Off) > 0 {
		fmt.Fprintln(c.out, "  not in force:")
		for _, s := range rs.Off {
			fmt.Fprintf(c.out, "    %s\n", s)
		}
	}
}

func printDiagnostics(c *cli, diags []any) (errors int) {
	for _, raw := range diags {
		d := asObject(raw)
		sev := str(d, "severity")
		if sev == "error" {
			errors++
		}
		fmt.Fprintf(c.out, "  %s: %s\n", sev, str(d, "message"))
	}
	return errors
}

// config reload: the server reads its configuration again (local only).
func cmdConfigReload(c *cli, args []string) error {
	fs := c.flags("[--json]")
	asJSON := fs.Bool("json", false, "as JSON")
	if words, _, err := parse(fs, args); err != nil {
		return err
	} else if len(words) > 0 {
		return usageError{"reload takes no arguments"}
	}
	conn, err := c.connect(false)
	if err != nil {
		return err
	}
	defer conn.Close()
	r, err := c.call(conn, "server.config_reload", nil)
	if err != nil {
		return err
	}
	diags, _ := r["diagnostics"].([]any)
	failed := false
	for _, raw := range diags {
		if str(asObject(raw), "severity") == "error" {
			failed = true
		}
	}
	if *asJSON {
		if err := c.printJSON(r); err != nil {
			return err
		}
	} else {
		cfg := asObject(r["config"])
		if failed {
			fmt.Fprintf(c.out, "%s: not loaded, the previous configuration stays\n", str(cfg, "path"))
		} else {
			fmt.Fprintf(c.out, "%s: reloaded (generation %s)\n", str(cfg, "path"), num(r["generation"]))
		}
		printDiagnostics(c, diags)
	}
	if failed {
		return exitError{1}
	}
	return nil
}

// version: this program's, and the server's if one answers.
func cmdVersion(c *cli, args []string) error {
	fs := c.flags("[--json]")
	asJSON := fs.Bool("json", false, "as JSON")
	if _, _, err := parse(fs, args); err != nil {
		return err
	}
	out := object{"client": object{"name": "atlantis", "version": server.Version}}
	if conn, err := c.connect(false); err == nil {
		if v, err := c.call(conn, "server.version", nil); err == nil {
			v["endpoint"] = endpointText(c)
			out["server"] = v
		}
		conn.Close()
	}
	if *asJSON {
		return c.printJSON(out)
	}
	fmt.Fprintf(c.out, "atlantis %s\n", server.Version)
	if v := asObject(out["server"]); v != nil {
		fmt.Fprintf(c.out, "server   %s (api %s) at %s\n", str(v, "rex_version"), num(v["api_revision"]), str(v, "endpoint"))
	}
	return nil
}

// flagValue: the value of a server flag (--name V, --name=V, -name V)
// among args, else def.
func flagValue(args []string, name, def string) string {
	for i, a := range args {
		bare := strings.TrimLeft(a, "-")
		if bare == name && i+1 < len(args) && strings.HasPrefix(a, "-") {
			return args[i+1]
		}
		if v, ok := strings.CutPrefix(bare, name+"="); ok && strings.HasPrefix(a, "-") {
			return v
		}
	}
	return def
}

// serveBoolFlags: atlantis serve's flags that take no value.
var serveBoolFlags = map[string]bool{"allow-anonymous": true, "restore": true, "program-resume": true, "tailscale": true,
	"tailscale-members": true, "tailscale-outbound": true, "version": true}

// server start [SERVE-FLAGS...]: a server in the background, unless one
// is running already (its configuration then stands).
func cmdServerStart(c *cli, args []string) error {
	// Its own flags, and the global ones, out; the rest are atlantis serve's.
	var serveArgs []string
	asJSON := false
	maxLog := int64(50 << 20)
	for i := 0; i < len(args); i++ {
		a := args[i]
		bare := strings.TrimLeft(a, "-")
		name, value, hasValue := strings.Cut(bare, "=")
		next := func() (string, error) {
			if hasValue {
				return value, nil
			}
			if i+1 >= len(args) {
				return "", usageError{a + " needs a value"}
			}
			i++
			return args[i], nil
		}
		switch {
		case !strings.HasPrefix(a, "-"):
			return usageError{fmt.Sprintf("server start takes flags (atlantis serve's), not %q", a)}
		case name == "json":
			asJSON = !hasValue || value == "true"
		case name == "log-max-size":
			v, err := next()
			if err != nil {
				return err
			}
			if maxLog, err = parseSize(v); err != nil {
				return usageError{"--log-max-size: " + err.Error()}
			}
		case name == "S" || name == "server" || name == "timeout" || name == "C" || name == "client":
			if _, err := next(); err != nil {
				return err
			}
		case name == "v" || name == "verbose" || name == "autostart":
		case serveBoolFlags[name] || hasValue:
			serveArgs = append(serveArgs, a)
		case name == "h" || name == "help":
			fmt.Fprintln(c.err, "usage: atlantis server start [--log-max-size SIZE] [--json] [atlantis serve's flags]")
			serve([]string{"-h"})
			return nil
		default: // a serve flag with a value, perhaps ""
			v, err := next()
			if err != nil {
				return err
			}
			serveArgs = append(serveArgs, "--"+name, v)
		}
	}
	sock := flagValue(serveArgs, "socket", defaultSocket())
	stateDir := flagValue(serveArgs, "state-dir", defaultStateDir())
	if sock == "" {
		return usageError{"server start needs the Unix socket (to know it started, and to stop it)"}
	}
	logPath := filepath.Join(stateDir, "server.log")
	ep := client.Endpoint{Socket: sock}
	describe := func(conn *client.Conn, already bool) error {
		st, _ := c.call(conn, "server.status", nil)
		if asJSON {
			return c.printJSON(object{"already_running": already, "pid": st["pid"], "socket": sock, "log": logPath})
		}
		if already {
			fmt.Fprintf(c.out, "already running (pid %s) at %s\n", num(st["pid"]), sock)
		} else {
			fmt.Fprintf(c.out, "started (pid %s) at %s; its log: %s\n", num(st["pid"]), sock, logPath)
		}
		return nil
	}
	if conn, err := client.Dial(c.ctx, ep, client.Options{Timeout: c.timeout}); err == nil {
		defer conn.Close()
		return describe(conn, true)
	}
	if _, err := startDetached(serveArgs, stateDir, maxLog); err != nil {
		return err
	}
	deadline := time.Now().Add(max(c.timeout, 10*time.Second))
	for {
		conn, err := client.Dial(c.ctx, ep, client.Options{Timeout: time.Second})
		if err == nil {
			defer conn.Close()
			return describe(conn, false)
		}
		if time.Now().After(deadline) {
			fmt.Fprintf(c.err, "atlantis server start: no answer at %s; the end of its log (%s):\n", sock, logPath)
			c.out = c.err
			showLog(c, logPath, 10, false)
			return exitError{1}
		}
		select {
		case <-c.ctx.Done():
			return c.ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// parseSize: 50MiB, 10M, 1G, 4096.
func parseSize(s string) (int64, error) {
	units := []struct {
		suffix string
		mult   int64
	}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"GB", 1e9}, {"MB", 1e6}, {"KB", 1e3},
		{"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}, {"B", 1}}
	mult := int64(1)
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			s, mult = strings.TrimSuffix(s, u.suffix), u.mult
			break
		}
	}
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%q isn't a size", s)
	}
	return n * mult, nil
}

// server logs: the log of a server started in the background.
func cmdServerLogs(c *cli, args []string) error {
	fs := c.flags("[-f] [-n N] [--all] [--state-dir DIR]")
	follow := fs.Bool("follow", false, "keep printing what is added")
	fs.BoolVar(follow, "f", false, "keep printing what is added")
	lines := fs.Int("lines", 200, "the last N lines")
	fs.IntVar(lines, "n", 200, "the last N lines")
	all := fs.Bool("all", false, "the whole log")
	stateDir := fs.String("state-dir", defaultStateDir(), "the server's state directory")
	if words, _, err := parse(fs, args); err != nil {
		return err
	} else if len(words) > 0 {
		return usageError{"server logs takes no arguments"}
	}
	path := filepath.Join(*stateDir, "server.log")
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("no log at %s (only a server started in the background, by server start or autostart, logs there)", path)
	}
	n := *lines
	if *all {
		n = -1
	}
	return showLog(c, path, n, *follow)
}

// showLog prints a file's last n lines (n < 0: all), then, if follow, what
// is added until interrupted (starting again if it is truncated or
// replaced, as when a new server moves it aside).
func showLog(c *cli, path string, n int, follow bool) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	text := string(data)
	if n >= 0 {
		all := strings.SplitAfter(text, "\n")
		if all[len(all)-1] == "" {
			all = all[:len(all)-1]
		}
		if len(all) > n {
			all = all[len(all)-n:]
		}
		text = strings.Join(all, "")
	}
	io.WriteString(c.out, text)
	if !follow {
		return nil
	}
	offset := int64(len(data))
	fi0, _ := os.Stat(path)
	for {
		select {
		case <-c.ctx.Done():
			return nil
		case <-time.After(250 * time.Millisecond):
		}
		fi, err := os.Stat(path)
		if err != nil {
			continue
		}
		if fi.Size() < offset || (fi0 != nil && !os.SameFile(fi, fi0)) {
			offset, fi0 = 0, fi
		}
		if fi.Size() == offset {
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		f.Seek(offset, io.SeekStart)
		m, _ := io.Copy(c.out, f)
		f.Close()
		offset += m
	}
}
