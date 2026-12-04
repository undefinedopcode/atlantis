//go:build !windows

package client

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSSH(t *testing.T) {
	for in, want := range map[string]SSHTarget{
		"ssh://host":                      {Host: "host"},
		"ssh://host/":                     {Host: "host"},
		"ssh://me@host:2222":              {User: "me", Host: "host", Port: "2222"},
		"ssh://host/run/user/1000/x.sock": {Host: "host", Socket: "/run/user/1000/x.sock"},
		"ssh://me@[::1]:22/tmp/a b.sock":  {User: "me", Host: "::1", Port: "22", Socket: "/tmp/a b.sock"},
	} {
		ep, err := ParseEndpoint(in, "/default")
		if err != nil || ep.SSH != want || ep.Socket != "" || ep.URL != "" {
			t.Errorf("%s: %+v %v", in, ep, err)
		}
	}
	ep, _ := ParseEndpoint("ssh://me@host:2222/run/x.sock", "")
	if s := ep.String(); s != "ssh://me@host:2222/run/x.sock" {
		t.Errorf("String %q", s)
	}
	for _, in := range []string{"ssh://", "ssh://me:pw@host", "ssh://-oProxyCommand=x", "ssh://-x@host", "ssh://host?a=1"} {
		if ep, err := ParseEndpoint(in, ""); err == nil {
			t.Errorf("%s: %+v", in, ep)
		}
	}
	args := (SSHTarget{User: "me", Host: "h", Port: "2"}).args("/c/%C")
	if strings.Join(args, " ") != "-p 2 -o ControlPath=/c/%C -- me@h" {
		t.Errorf("args %q", args)
	}
}

// What runs on the host: rex if it's there, else atlantis, else a reason;
// ~/.local/bin first; the socket quoted.
func TestSSHRemoteCommand(tb *testing.T) {
	t := tb
	run := func(t SSHTarget, bins ...string) (string, int) {
		home, bin := tb.TempDir(), tb.TempDir()
		os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o755)
		for _, b := range bins {
			dir := bin
			if strings.HasPrefix(b, "~") {
				b, dir = b[1:], filepath.Join(home, ".local", "bin")
			}
			os.WriteFile(filepath.Join(dir, b), []byte("#!/bin/sh\necho "+b+" \"$@\"\n"), 0o755)
		}
		os.Symlink("/bin/sh", filepath.Join(bin, "sh"))
		// As ssh hands it to the login shell.
		cmd := exec.Command("/bin/sh", "-c", t.remoteCommand())
		cmd.Env = []string{"HOME=" + home, "PATH=" + bin} // not the machine's rex
		out, _ := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), cmd.ProcessState.ExitCode()
	}
	sock := SSHTarget{Host: "h", Socket: "/run/it's here.sock"}
	if out, _ := run(sock, "rex", "atlantis"); out != "rex -S unix:///run/it's here.sock __internal dial-stdio" {
		t.Errorf("rex: %q", out)
	}
	if out, _ := run(SSHTarget{Host: "h"}, "atlantis", "~rex"); out != "rex __internal dial-stdio" {
		t.Errorf("~/.local/bin: %q", out)
	}
	if out, _ := run(sock, "atlantis"); out != "atlantis dial-stdio -S unix:///run/it's here.sock" {
		t.Errorf("atlantis: %q", out)
	}
	if out, code := run(sock); code != 127 || !strings.HasPrefix(out, "neither rex nor atlantis is installed here") {
		t.Errorf("neither: %d %q", code, out)
	}
}
