//go:build darwin

package main

import (
	"errors"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// On macOS, server install writes a LaunchAgent and loads it: the server
// starts when you log in and runs until you log out. Starting at boot,
// before anyone logs in, would take a LaunchDaemon (root's), so --user is
// the same here. launchd restarts the server if it fails, not when it's
// stopped (atlantis server stop).

const agentLabel = "com.undefinedopcode.atlantis"

const agentMarker = "<!-- Written by atlantis server install; atlantis server uninstall removes it. -->"

func agentPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", agentLabel+".plist")
}

// agentEnv: the environment that places the server's files, carried into
// the agent so that it finds what this command does.
var agentEnv = []string{"XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "REX_CONFIG"}

func plistString(s string) string { return "<string>" + html.EscapeString(s) + "</string>" }

func agentText(exe string, flags []string, env []string, logPath string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(agentMarker + "\n")
	b.WriteString("<plist version=\"1.0\">\n<dict>\n")
	b.WriteString("\t<key>Label</key>\n\t" + plistString(agentLabel) + "\n")
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, a := range append([]string{exe, "serve"}, flags...) {
		b.WriteString("\t\t" + plistString(a) + "\n")
	}
	b.WriteString("\t</array>\n")
	if len(env) > 0 {
		b.WriteString("\t<key>EnvironmentVariables</key>\n\t<dict>\n")
		for _, e := range env {
			k, v, _ := strings.Cut(e, "=")
			b.WriteString("\t\t<key>" + html.EscapeString(k) + "</key>\n\t\t" + plistString(v) + "\n")
		}
		b.WriteString("\t</dict>\n")
	}
	b.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n")
	// Again after a failure, not after atlantis server stop.
	b.WriteString("\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>\n")
	// A terminal server: run as an app would, not throttled as a daemon.
	b.WriteString("\t<key>ProcessType</key>\n\t" + plistString("Interactive") + "\n")
	b.WriteString("\t<key>StandardOutPath</key>\n\t" + plistString(logPath) + "\n")
	b.WriteString("\t<key>StandardErrorPath</key>\n\t" + plistString(logPath) + "\n")
	b.WriteString("</dict>\n</plist>\n")
	return b.String()
}

func ourAgent(path string) (exists bool, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	if !strings.Contains(string(b), agentMarker) {
		return true, fmt.Errorf("%s wasn't written by atlantis server install: left alone", path)
	}
	return true, nil
}

// launchDomain: the login session's (gui/UID), or without one, as over
// ssh with nobody logged in at the screen, the user's (user/UID).
func launchDomain() string {
	uid := strconv.Itoa(os.Getuid())
	if exec.Command("launchctl", "print", "gui/"+uid).Run() == nil {
		return "gui/" + uid
	}
	return "user/" + uid
}

func agentLoaded(domain string) bool {
	return exec.Command("launchctl", "print", domain+"/"+agentLabel).Run() == nil
}

func installServer(in *installer, exe string, rec installRecord) (object, error) {
	path := agentPath()
	if _, err := ourAgent(path); err != nil {
		return nil, err
	}
	if rec.User {
		in.note("on macOS the server starts when you log in either way (starting at boot would take a LaunchDaemon, run as root)")
	}
	var env []string
	for _, k := range agentEnv {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	logPath := filepath.Join(defaultStateDir(), "server.log")
	if !in.dryRun {
		if err := os.MkdirAll(defaultStateDir(), 0o700); err != nil {
			return nil, err
		}
	}
	if err := in.write(path, agentText(exe, rec.Flags, env, logPath)); err != nil {
		return nil, err
	}
	result := object{"platform": "darwin", "agent": path, "log": logPath, "started": false}
	free, err := in.takeOver("when you next log in")
	if err != nil {
		return nil, err
	}
	if !free {
		// Loading it now would start a second server, which fails on the
		// socket and is started again and again.
		return result, nil
	}
	domain := launchDomain()
	if agentLoaded(domain) {
		if err := in.run("launchctl", "bootout", domain+"/"+agentLabel); err != nil {
			return nil, err
		}
	}
	if err := in.run("launchctl", "bootstrap", domain, path); err != nil {
		return nil, err
	}
	pid, err := in.started()
	if err != nil {
		return nil, err
	}
	result["started"], result["pid"] = !in.dryRun, pid
	in.note("its log: atlantis server logs (%s)", logPath)
	return result, nil
}

func uninstallServer(in *installer) (object, error) {
	path := agentPath()
	exists, err := ourAgent(path)
	if err != nil {
		return nil, err
	}
	result := object{"platform": "darwin", "agent": path, "removed": false}
	if !exists {
		in.note("not installed: there's no %s", path)
		return result, nil
	}
	// Unloading it stops the server, and with it the programs in its
	// sessions (they're saved, and restored when a server next starts).
	if domain := launchDomain(); agentLoaded(domain) {
		if err := in.run("launchctl", "bootout", domain+"/"+agentLabel); err != nil {
			return nil, err
		}
	}
	if err := in.remove(path); err != nil {
		return nil, err
	}
	result["removed"] = !in.dryRun
	return result, nil
}
