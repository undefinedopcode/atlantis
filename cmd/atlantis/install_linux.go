//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// On Linux, server install writes a systemd user unit, atlantis.service,
// enables it, and turns on lingering (loginctl enable-linger) so the user
// manager, and the server with it, runs from boot and while you're logged
// out. With --user, lingering is left as it is: the server starts when you
// log in and stops when you log out.

const unitName = "atlantis.service"

// unitMarker: the first line of a unit atlantis wrote (one it didn't, such
// as a home-manager module's, is left alone).
const unitMarker = "# Written by atlantis server install; atlantis server uninstall removes it."

// unitEnv: the environment that places the server's files, carried into
// the unit so that it finds what this command does.
var unitEnv = []string{"XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "REX_CONFIG"}

func unitPath() string {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "systemd", "user", unitName)
}

// unitText: the unit for exe with the server's flags. KillMode=mixed:
// systemd sends SIGTERM to the server alone, which saves its sessions and
// ends its programs, and then kills whatever is left.
func unitText(exe string, flags []string, env []string) string {
	var b strings.Builder
	fmt.Fprintln(&b, unitMarker)
	fmt.Fprintln(&b, "[Unit]")
	fmt.Fprintln(&b, "Description=atlantis (Rex server)")
	fmt.Fprintln(&b, "Documentation=https://github.com/undefinedopcode/atlantis")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "[Service]")
	for _, e := range env {
		fmt.Fprintln(&b, "Environment="+systemdQuote(e))
	}
	argv := append([]string{exe, "serve"}, flags...)
	for i, a := range argv {
		argv[i] = systemdQuote(a)
	}
	fmt.Fprintln(&b, "ExecStart="+strings.Join(argv, " "))
	fmt.Fprintln(&b, "KillMode=mixed")
	fmt.Fprintln(&b, "Restart=on-failure")
	fmt.Fprintln(&b, "RestartSec=2")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "[Install]")
	fmt.Fprintln(&b, "WantedBy=default.target")
	return b.String()
}

// systemdQuote: one word of an ExecStart= or Environment= line. % and $
// are systemd's specifiers and variables, so doubled.
func systemdQuote(s string) string {
	s = strings.ReplaceAll(s, "%", "%%")
	s = strings.ReplaceAll(s, "$", "$$")
	if s != "" && !strings.ContainsAny(s, " \t\n\"'\\;") {
		return s
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\t", `\t`)
	return `"` + r.Replace(s) + `"`
}

// ourUnit: whether path is a unit server install wrote (false, nil when
// there is none).
func ourUnit(path string) (exists bool, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	if !strings.HasPrefix(string(b), unitMarker) {
		return true, fmt.Errorf("%s wasn't written by atlantis server install (a home-manager module's, or your own?): left alone", path)
	}
	return true, nil
}

func haveSystemd() error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("server install needs systemd (systemctl), and there's none here; atlantis server start runs a server until the machine restarts")
	}
	if fi, err := os.Stat("/run/systemd/system"); err != nil || !fi.IsDir() {
		return errors.New("server install needs systemd running as the init system; atlantis server start runs a server until the machine restarts")
	}
	return nil
}

func userName() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return strconv.Itoa(os.Getuid())
}

// lingering: whether the account's user manager runs while it's logged
// out (loginctl's Linger).
func lingering(name string) bool {
	out, err := exec.Command("loginctl", "show-user", name, "--property=Linger", "--value").Output()
	return err == nil && strings.TrimSpace(string(out)) == "yes"
}

func installServer(in *installer, exe string, rec installRecord) (object, error) {
	if err := haveSystemd(); err != nil {
		return nil, err
	}
	path := unitPath()
	if _, err := ourUnit(path); err != nil {
		return nil, err
	}
	var env []string
	for _, k := range unitEnv {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	if err := in.write(path, unitText(exe, rec.Flags, env)); err != nil {
		return nil, err
	}
	if err := in.run("systemctl", "--user", "daemon-reload"); err != nil {
		return nil, err
	}
	if err := in.run("systemctl", "--user", "enable", unitName); err != nil {
		return nil, err
	}
	next := "at the next boot"
	if rec.User {
		next = "when you next log in"
	} else if name := userName(); lingering(name) {
		in.note("lingering is on already: your user manager, and the server, run while you're logged out")
	} else if err := in.run("loginctl", "enable-linger", name); err != nil {
		in.note("lingering couldn't be turned on (%v): the server starts when you log in, and an administrator can turn it on with: sudo loginctl enable-linger %s", err, name)
		next = "when you next log in"
	}
	result := object{"platform": "linux", "unit": path, "started": false}
	free, err := in.takeOver(next)
	if err != nil {
		return nil, err
	}
	if free {
		if err := in.run("systemctl", "--user", "restart", unitName); err != nil {
			return nil, err
		}
		pid, err := in.started()
		if err != nil {
			return nil, err
		}
		result["started"], result["pid"] = !in.dryRun, pid
	}
	in.note("its log: journalctl --user -u atlantis")
	return result, nil
}

func uninstallServer(in *installer) (object, error) {
	path := unitPath()
	exists, err := ourUnit(path)
	if err != nil {
		return nil, err
	}
	result := object{"platform": "linux", "unit": path, "removed": false}
	if !exists {
		in.note("not installed: there's no %s", path)
		return result, nil
	}
	// Stopping it ends the programs in its sessions (they're saved, and
	// restored when a server next starts).
	if err := in.run("systemctl", "--user", "disable", "--now", unitName); err != nil {
		return nil, err
	}
	if err := in.remove(path); err != nil {
		return nil, err
	}
	if err := in.run("systemctl", "--user", "daemon-reload"); err != nil {
		return nil, err
	}
	in.note("lingering stays on (other services of yours may need it): loginctl disable-linger turns it off")
	result["removed"] = !in.dryRun
	return result, nil
}
