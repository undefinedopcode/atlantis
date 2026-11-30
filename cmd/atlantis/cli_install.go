package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/internal/client"
)

// server install and uninstall, as Rex's: the server starts on its own,
// at boot (and keeps running while you're logged out), or with --user at
// sign-in. Per platform (install_*.go): a systemd user unit on Linux, a
// LaunchAgent on macOS, a Windows Service or a sign-in entry on Windows.
// Each change is printed before it's made; --dry-run only prints.

// installRecord: what server install set up, kept beside the server's
// state, so that running it again keeps the flags.
type installRecord struct {
	Flags []string `json:"flags"`
	User  bool     `json:"user,omitempty"`
}

func installRecordPath() string { return filepath.Join(defaultStateDir(), "install.json") }

func readInstallRecord() (installRecord, bool) {
	var r installRecord
	b, err := os.ReadFile(installRecordPath())
	if err != nil || json.Unmarshal(b, &r) != nil {
		return installRecord{}, false
	}
	return r, true
}

// installer runs and reports the steps.
type installer struct {
	c      *cli
	dryRun bool
	asJSON bool
	steps  []string
	notes  []string
}

func (in *installer) w() io.Writer {
	if in.asJSON {
		return in.c.err
	}
	return in.c.out
}

// do says what it's about to do, then does it (unless --dry-run).
func (in *installer) do(what string, f func() error) error {
	in.steps = append(in.steps, what)
	fmt.Fprintln(in.w(), what)
	if in.dryRun {
		return nil
	}
	return f()
}

// run is do for a command: "$ systemctl --user enable atlantis.service".
func (in *installer) run(name string, args ...string) error {
	line := shellQuote(append([]string{name}, args...))
	return in.do("$ "+line, func() error {
		out, err := exec.CommandContext(in.c.ctx, name, args...).CombinedOutput()
		if err != nil {
			msg := strings.TrimSpace(string(out))
			if msg == "" {
				return fmt.Errorf("%s: %w", line, err)
			}
			return fmt.Errorf("%s: %w: %s", line, err, msg)
		}
		return nil
	})
}

// write is do for a file (written whole, then renamed into place).
func (in *installer) write(path, content string) error {
	err := in.do("writing "+path, func() error {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
			return err
		}
		return os.Rename(tmp, path)
	})
	if err == nil && in.dryRun {
		for _, l := range strings.Split(strings.TrimRight(content, "\n"), "\n") {
			fmt.Fprintln(in.w(), "  | "+l)
		}
	}
	return err
}

func (in *installer) remove(path string) error {
	return in.do("removing "+path, func() error { return os.Remove(path) })
}

// note: something to know, not a change.
func (in *installer) note(format string, args ...any) {
	s := fmt.Sprintf(format, args...)
	in.notes = append(in.notes, s)
	fmt.Fprintln(in.w(), s)
}

// takeOver: whether the installed server may start now: none is running,
// or the one running was idle and has stopped for it. A server with
// sessions or clients keeps running; the installed one starts next time
// (when, as the platform says it).
func (in *installer) takeOver(next string) (bool, error) {
	sock := defaultSocket()
	conn, err := client.Dial(in.c.ctx, client.Endpoint{Socket: sock}, client.Options{Timeout: in.c.timeout})
	if err != nil {
		return true, nil // none
	}
	defer conn.Close()
	st, _ := in.c.call(conn, "server.status", nil)
	pid := num(st["pid"])
	if in.dryRun {
		in.note("a server is running (pid %s): it would be stopped if idle, for the installed one to start", pid)
		return true, nil
	}
	_, err = in.c.call(conn, "server.stop", object{"if_idle": true})
	if client.Code(err) == "conflict" {
		in.note("a server with sessions or clients is running (pid %s): it keeps running, and the installed one starts %s", pid, next)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	in.steps = append(in.steps, "stopped the idle server (pid "+pid+")")
	fmt.Fprintf(in.w(), "stopped the idle server (pid %s), for the installed one\n", pid)
	select {
	case <-conn.Done():
	case <-time.After(10 * time.Second):
		return false, fmt.Errorf("the idle server (pid %s) didn't stop", pid)
	}
	return true, nil
}

// started waits for the installed server to answer, and says so.
func (in *installer) started() (string, error) {
	if in.dryRun {
		return "", nil
	}
	sock := defaultSocket()
	deadline := time.Now().Add(20 * time.Second)
	var c *client.Conn
	for {
		var err error
		if c, err = client.Dial(in.c.ctx, client.Endpoint{Socket: sock}, client.Options{Timeout: time.Second}); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("the installed server didn't answer at %s: %w", sock, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	defer c.Close()
	st, _ := in.c.call(c, "server.status", nil)
	pid := num(st["pid"])
	fmt.Fprintf(in.w(), "started (pid %s) at %s\n", pid, defaultSocket())
	return pid, nil
}

func (in *installer) report(result object) error {
	if !in.asJSON {
		return nil
	}
	result["steps"] = nonNilStrings(in.steps)
	result["notes"] = nonNilStrings(in.notes)
	result["dry_run"] = in.dryRun
	return in.c.printJSON(result)
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// checkServeFlags: flags serve takes, but not --socket: commands look for
// the server at its default socket.
func checkServeFlags(flags []string) error {
	fs, _ := newServeFlags(flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(flags); err != nil {
		return usageError{"server flags: " + err.Error()}
	}
	if fs.NArg() > 0 {
		return usageError{fmt.Sprintf("server flags: %q isn't a flag", fs.Arg(0))}
	}
	var bad error
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "socket" || f.Name == "version" {
			bad = usageError{"server flags: --" + f.Name + " can't be installed (commands look for the server at its default socket)"}
		}
	})
	return bad
}

// server install [--user] [--dry-run] [--json] [-- SERVE-FLAG...]
func cmdServerInstall(c *cli, args []string) error {
	fs := c.flags("[--user] [--dry-run] [--json] [-- SERVER-FLAG...]")
	user := fs.Bool("user", false, "start the server when you sign in (and stop it when you sign out), instead of at boot")
	dryRun := fs.Bool("dry-run", false, "only say what would be done")
	asJSON := fs.Bool("json", false, "what was done, as JSON")
	own, serverFlags, given := splitInstallArgs(fs, args)
	words, _, err := parse(fs, own)
	if err != nil {
		return err
	}
	if len(words) > 0 {
		return usageError{"install takes no arguments (server flags go after --)"}
	}
	rest := []string(nil)
	if given {
		rest = append([]string{}, serverFlags...)
	}
	if c.server != "" && !serverIsLocal(c.server) {
		return usageError{"install sets up this machine's server (-S is for a running one)"}
	}
	rec, had := readInstallRecord()
	if rest != nil { // given (-- alone: none)
		rec.Flags = rest
	} else if !had {
		rec.Flags = nil
	}
	if err := checkServeFlags(rec.Flags); err != nil {
		return err
	}
	rec.User = *user
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	in := &installer{c: c, dryRun: *dryRun, asJSON: *asJSON}
	if in.dryRun {
		fmt.Fprintln(in.w(), "dry run: nothing is changed")
	}
	result, err := installServer(in, exe, rec)
	if err != nil {
		return err
	}
	if !in.dryRun {
		b, _ := json.MarshalIndent(rec, "", "  ")
		if err := os.MkdirAll(defaultStateDir(), 0o700); err == nil {
			os.WriteFile(installRecordPath(), append(b, '\n'), 0o600)
		}
	}
	result["flags"] = nonNilStrings(rec.Flags)
	result["user"] = rec.User
	return in.report(result)
}

// splitInstallArgs: install's own flags (and the global ones), and the
// server's. These follow "--", or, as Windows PowerShell drops a "--"
// before running a program, are any flag that isn't install's. given:
// there were server flags, or a "--" (alone, it clears them).
func splitInstallArgs(fs *flag.FlagSet, args []string) (own, server []string, given bool) {
	serveFS, _ := newServeFlags(flag.ContinueOnError)
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return own, append(server, args[i+1:]...), true
		}
		name, _, hasValue := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if !strings.HasPrefix(a, "-") || a == "-" || fs.Lookup(name) != nil {
			own = append(own, a)
			if f := fs.Lookup(name); f != nil && !hasValue && !isBoolFlag(f) && i+1 < len(args) {
				own = append(own, args[i+1])
				i++
			}
			continue
		}
		server, given = append(server, a), true
		if f := serveFS.Lookup(name); f != nil && !hasValue && !isBoolFlag(f) && i+1 < len(args) {
			server = append(server, args[i+1])
			i++
		}
	}
	return own, server, given
}

// server uninstall [--user] [--dry-run] [--json]
func cmdServerUninstall(c *cli, args []string) error {
	fs := c.flags("[--dry-run] [--json]")
	fs.Bool("user", false, "accepted, as install takes it: uninstall undoes either")
	dryRun := fs.Bool("dry-run", false, "only say what would be done")
	asJSON := fs.Bool("json", false, "what was done, as JSON")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) > 0 {
		return usageError{"uninstall takes no arguments"}
	}
	in := &installer{c: c, dryRun: *dryRun, asJSON: *asJSON}
	if in.dryRun {
		fmt.Fprintln(in.w(), "dry run: nothing is changed")
	}
	result, err := uninstallServer(in)
	if err != nil {
		return err
	}
	if !in.dryRun {
		os.Remove(installRecordPath())
	}
	return in.report(result)
}

// shellQuote: argv as a shell would need it typed, for showing.
func shellQuote(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if a != "" && !strings.ContainsAny(a, " \t\n\"'\\$`;&|<>()*?[]{}!#~") {
			out[i] = a
			continue
		}
		out[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(out, " ")
}
