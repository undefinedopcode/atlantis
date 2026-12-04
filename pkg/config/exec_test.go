//go:build !windows

package config

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func doScript(t *testing.T, src string) (DoResult, []string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var warnings []string
	res, err := Do(ctx, DoOptions{Name: "-e", Source: src, Host: &host{},
		Diagnostic: func(severity, msg string) { warnings = append(warnings, severity+" "+msg) }})
	return res, warnings, err
}

func alive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

// rex.exec.start as Rex 1.0.2 answers (measured with rex do).
func TestExecStart(t *testing.T) {
	res, warnings, err := doScript(t, `
		local out = {}
		local function say(...)
			local t = {}
			for i = 1, select("#", ...) do t[i] = tostring((select(i, ...))) end
			out[#out + 1] = table.concat(t, " ")
		end
		local h = rex.exec.start({"sh", "-c", "echo a; sleep 0.2; echo b; echo e >&2; exit 2"},
			{stdout = function(s) say("OUT", (s:gsub("\n", "|"))) end})
		say(type(h), type(h.pid), h:running(), h.nope)
		local r = h:wait()
		say(r.code, r.stdout, r.stderr, r.ok, r.timed_out, h:running())
		h = rex.exec.start({"sleep", "5"})
		say(h:wait(0.1))
		say(h:kill("int"), h:wait().signal, h:kill())
		say(h:kill("SIGBOGUS"))
		h = rex.exec.start({"cat"}, {stdin = true})
		say(h:write("x"), h:write(5)) h:close_stdin()
		say(h:write("y"))
		say(h:wait().stdout)
		say(rex.exec.start({"cat"}):write("z"))
		say(rex.exec.start({"/no/such"}))
		say(rex.exec.start({}))
		say(rex.exec.start({"true"}, {stdout = 5}))
		say(rex.exec({"true"}, {stdout = function() end}))
		r = rex.exec.start({"sleep", "5"}, {timeout = 0.1}):wait()
		say(r.code, r.signal, r.timed_out, r.ok)
		say(rex.exec.start({"sh", "-c", "echo x"}, {stdout = function() error("boom") end}):wait())
		rex.exec.start({"true"}, {bogus = 1}):wait()
		return table.concat(out, "\n")
	`)
	want := strings.Join([]string{
		"userdata number true nil",
		"OUT a|", "OUT b|",
		"2 nil e\n false nil false",
		"nil timeout",
		"true SIGINT true",
		`nil h:kill: unknown signal "SIGBOGUS"`,
		"true true",
		"nil h:write: stdin is closed",
		"x5",
		"nil h:write: stdin is not open. Start the command with stdin = true to write to it",
		"nil /no/such: fork/exec /no/such: no such file or directory",
		"nil rex.exec: argv is empty, but it needs at least the program to run",
		"nil rex.exec: stdout must be true, false or a function, got number",
		"nil rex.exec: stdout = function needs rex.exec.start, because rex.exec returns the output only when the command exits",
		"-1 SIGTERM true false",
	}, "\n")
	got, _ := res.Value.(string)
	if err != nil || !strings.HasPrefix(got, want) {
		t.Fatalf("got %q %v\nwant %q…", got, err, want)
	}
	if rest := strings.TrimPrefix(got, want+"\n"); !strings.HasPrefix(rest, "nil rex.exec: stdout callback: -e:") || !strings.Contains(rest, "boom") {
		t.Errorf("callback error: %q", rest)
	}
	if len(warnings) != 1 || warnings[0] != `warning -e:29: rex.exec: option "bogus" is not supported by this version of Rex and was ignored` {
		t.Errorf("warnings %q", warnings)
	}
}

// A command lasts as long as the work that started it: the top level, the
// script, or an init.lua action; detach = true outlives them all. Output
// for callbacks reaches them while the script idles.
func TestExecStartLifetime(t *testing.T) {
	pids := filepath.Join(t.TempDir(), "pids")
	res, _, err := doScript(t, `
		local top = rex.exec.start({"sleep", "30"})
		local detached = rex.exec.start({"sleep", "30"}, {detach = true})
		local seen = {}
		rex.after(0.05, function()
			local timer = rex.exec.start({"sleep", "30"})
			rex.exec.start({"sh", "-c", "echo late"}, {stdout = function(s) seen[#seen + 1] = s end})
			rex.after(0.5, function()
				local f = io.open("`+pids+`", "w")
				f:write(top.pid, " ", detached.pid, " ", timer.pid, " ", tostring(timer:running()), " ", tostring(top:running()), " ", table.concat(seen))
				f:close()
			end)
		end)
	`)
	if err != nil || res.Code != 0 {
		t.Fatal(res, err)
	}
	data, err := os.ReadFile(pids)
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(data))
	if len(f) != 6 || f[3] != "true" || f[4] != "false" || f[5] != "late" {
		t.Fatalf("seen %q", data)
	}
	top, _ := strconv.Atoi(f[0])
	detached, _ := strconv.Atoi(f[1])
	timer, _ := strconv.Atoi(f[2])
	defer syscall.Kill(detached, syscall.SIGKILL)
	time.Sleep(100 * time.Millisecond)
	if alive(top) || alive(timer) || !alive(detached) {
		t.Errorf("alive: top %v timer %v detached %v", alive(top), alive(timer), alive(detached))
	}

	// An action's commands end when it returns.
	c := Load(write(t, map[string]string{"init.lua": `
		rex.action{name = "go", title = "Go", run = function()
			local h = rex.exec.start({"sleep", "30"})
			local d = rex.exec.start({"sleep", "30"}, {detach = true})
			return h.pid .. " " .. d.pid
		end}
	`}), t.Logf)
	if c.Err != nil {
		t.Fatal(c.Err)
	}
	defer c.Close()
	out, err := c.Run(context.Background(), "go", object{}, nil, &host{})
	if err != nil {
		t.Fatal(err)
	}
	f = strings.Fields(out.(string))
	h, _ := strconv.Atoi(f[0])
	d, _ := strconv.Atoi(f[1])
	defer syscall.Kill(d, syscall.SIGKILL)
	time.Sleep(100 * time.Millisecond)
	if alive(h) || !alive(d) {
		t.Errorf("action: started %v detached %v", alive(h), alive(d))
	}
}
