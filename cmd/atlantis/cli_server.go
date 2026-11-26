package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/undefinedopcode/atlantis/internal/client"
	"github.com/undefinedopcode/atlantis/internal/config"
	"github.com/undefinedopcode/atlantis/internal/server"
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
		if url := str(ts, "auth_url"); url != "" {
			line += ", log in at " + url
		}
		fmt.Fprintf(tw, "tailscale\t%s\n", line)
	}
	fmt.Fprintf(tw, "endpoint\t%s\n", endpointText(c))
	return tw.Flush()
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
	fs := c.flags("[PATH] [--json]")
	asJSON := fs.Bool("json", false, "as JSON")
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
	}
	if *asJSON {
		if err := c.printJSON(report); err != nil {
			return err
		}
	} else {
		printConfigReport(c, cfg)
	}
	if cfg.Err != nil {
		return exitError{1}
	}
	return nil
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
		return
	}
	if cfg.Err != nil {
		fmt.Fprintf(c.out, "%s: error: %v\n", cfg.Path, cfg.Err)
		return
	}
	fmt.Fprintf(c.out, "%s: ok\n", cfg.Path)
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
