//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemdQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/bin/atlantis":        "/usr/bin/atlantis",
		"--listen=127.0.0.1:7297":  "--listen=127.0.0.1:7297",
		"/home/me/my dir/atlantis": `"/home/me/my dir/atlantis"`,
		`a"b`:                      `"a\"b"`,
		"100%":                     "100%%",
		"$HOME":                    "$$HOME",
		"":                         `""`,
	} {
		if got := systemdQuote(in); got != want {
			t.Errorf("systemdQuote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestUnitText(t *testing.T) {
	u := unitText("/opt/my apps/atlantis", []string{"--tailscale", "--tailscale-hostname", "harbour"},
		[]string{"XDG_STATE_HOME=/tmp/state dir"})
	for _, want := range []string{
		unitMarker + "\n[Unit]\n",
		`Environment="XDG_STATE_HOME=/tmp/state dir"`,
		`ExecStart="/opt/my apps/atlantis" serve --tailscale --tailscale-hostname harbour`,
		"KillMode=mixed",
		"WantedBy=default.target",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q:\n%s", want, u)
		}
	}
}

func TestCheckServeFlags(t *testing.T) {
	for _, ok := range [][]string{nil, {"--tailscale"}, {"--listen", "127.0.0.1:7297", "--restore=false"}} {
		if err := checkServeFlags(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range [][]string{{"--no-such-flag"}, {"--socket", "/tmp/x.sock"}, {"stray"}, {"--listen"}} {
		if err := checkServeFlags(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}

// installEnv: a home of its own, so nothing reaches the real one.
func installEnv(t *testing.T) string {
	d := t.TempDir()
	t.Setenv("HOME", d)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(d, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(d, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(d, "run"))
	t.Setenv("REX_CONFIG", "")
	return d
}

func runInstall(t *testing.T, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := runCLIWith(context.Background(), append([]string{"server"}, args...), 0, &out, &errb)
	return code, out.String(), errb.String()
}

func TestInstallDryRun(t *testing.T) {
	if haveSystemd() != nil {
		t.Skip("no systemd here")
	}
	d := installEnv(t)
	code, out, errs := runInstall(t, "install", "--dry-run", "--", "--tailscale")
	if code != 0 {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	unit := filepath.Join(d, "config", "systemd", "user", unitName)
	for _, want := range []string{
		"dry run: nothing is changed",
		"writing " + unit,
		"  | ExecStart=",
		" serve --tailscale\n",
		"  | Environment=XDG_RUNTIME_DIR=" + filepath.Join(d, "run"),
		"$ systemctl --user daemon-reload",
		"$ systemctl --user enable atlantis.service",
		"$ systemctl --user restart atlantis.service",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run lacks %q:\n%s", want, out)
		}
	}
	if _, err := os.Stat(unit); err == nil {
		t.Errorf("the dry run wrote %s", unit)
	}
	if _, err := os.Stat(installRecordPath()); err == nil {
		t.Errorf("the dry run kept a record")
	}

	if !strings.Contains(out, "$ loginctl enable-linger ") && !strings.Contains(out, "lingering is on already") {
		t.Errorf("lingering wasn't turned on:\n%s", out)
	}

	// --user leaves lingering alone.
	_, out, _ = runInstall(t, "install", "--user", "--dry-run")
	if strings.Contains(out, "enable-linger") {
		t.Errorf("--user turned on lingering:\n%s", out)
	}

	// Without "--" (Windows PowerShell drops it), as well.
	_, out, _ = runInstall(t, "install", "--dry-run", "--tailscale", "--tailscale-hostname", "harbour", "--user")
	if !strings.Contains(out, " serve --tailscale --tailscale-hostname harbour\n") || strings.Contains(out, "enable-linger") {
		t.Errorf("server flags without --:\n%s", out)
	}

	// Bad flags change nothing.
	if code, _, _ := runInstall(t, "install", "--dry-run", "--", "--socket", "/tmp/x"); code == 0 {
		t.Errorf("--socket was accepted")
	}
}

func TestInstallKeepsFlags(t *testing.T) {
	if haveSystemd() != nil {
		t.Skip("no systemd here")
	}
	installEnv(t)
	os.MkdirAll(defaultStateDir(), 0o700)
	b, _ := json.Marshal(installRecord{Flags: []string{"--tailscale"}})
	os.WriteFile(installRecordPath(), b, 0o600)
	_, out, _ := runInstall(t, "install", "--dry-run")
	if !strings.Contains(out, " serve --tailscale\n") {
		t.Errorf("the kept flags weren't used:\n%s", out)
	}
	_, out, _ = runInstall(t, "install", "--dry-run", "--")
	if !strings.Contains(out, " serve\n") {
		t.Errorf("-- alone didn't clear the flags:\n%s", out)
	}
}

func TestInstallLeavesOthersUnits(t *testing.T) {
	if haveSystemd() != nil {
		t.Skip("no systemd here")
	}
	installEnv(t)
	unit := unitPath()
	os.MkdirAll(filepath.Dir(unit), 0o755)
	os.WriteFile(unit, []byte("[Service]\nExecStart=/somewhere/atlantis serve\n"), 0o644)
	if code, _, errs := runInstall(t, "install", "--dry-run"); code == 0 || !strings.Contains(errs, "left alone") {
		t.Errorf("install took over another unit (exit %d): %s", code, errs)
	}
	if code, _, errs := runInstall(t, "uninstall", "--dry-run"); code == 0 || !strings.Contains(errs, "left alone") {
		t.Errorf("uninstall took another unit (exit %d): %s", code, errs)
	}
	os.Remove(unit)
	if code, out, _ := runInstall(t, "uninstall", "--dry-run"); code != 0 || !strings.Contains(out, "not installed") {
		t.Errorf("uninstall with nothing installed: exit %d: %s", code, out)
	}
}
