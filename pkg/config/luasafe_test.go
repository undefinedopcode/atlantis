package config

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A configuration file can't end the server or read its stdin: Rex's
// errors, in Rex's words (measured with rex config check).
func TestConfigGuards(t *testing.T) {
	for src, want := range map[string]string{
		"os.exit(3)":                            "init.lua:1: " + msgNoExit,
		"local ok, e = pcall(os.exit) error(e)": "init.lua:1: " + msgNoExit,
		"dofile()":                              "init.lua:1: " + msgDofile,
		"loadfile()":                            "init.lua:1: " + msgLoadfile,
		"io.read()":                             "init.lua:1: " + msgIORead,
		"for l in io.lines() do end":            "init.lua:1: " + msgIOLines,
		"io.stdin:read()":                       "init.lua:1: " + msgStdinRead,
		"local function f() return f() + 1 end f()": "init.lua:1: stack overflow",
	} {
		c := Load(write(t, map[string]string{"init.lua": src}), t.Logf)
		if c.Err == nil || !strings.HasSuffix(c.Err.Error(), want) {
			t.Errorf("%s: %v, want …%s", src, c.Err, want)
		}
	}
	// What has a file still works.
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("data.txt", "line\n")
	write("more.lua", "x = 1")
	write("init.lua", strings.ReplaceAll(`
		local f = assert(io.open(DIR .. "/data.txt"))
		assert(f:read("*l") == "line")
		f:close()
		for l in io.lines(DIR .. "/data.txt") do assert(l == "line") end
		dofile(DIR .. "/more.lua")
		assert(loadfile(DIR .. "/more.lua"))
		io.input(DIR .. "/data.txt")
		assert(io.read("*l") == "line")
		local ok, msg = io.stdout:close()
		assert(ok == nil and msg == "cannot close standard file")
	`, "DIR", "'"+dir+"'"))
	if c := Load(filepath.Join(dir, "init.lua"), t.Logf); c.Err != nil {
		t.Fatal(c.Err)
	}
}

// In a script, os.exit ends the script as rex.stop does; math.huge is no
// limit; rex.json.encode says what it can't encode; timers say whether
// they're active.
func TestDoScriptSemantics(t *testing.T) {
	run := func(src string) (DoResult, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return Do(ctx, DoOptions{Name: "-e", Source: src, Host: &host{}})
	}
	if res, err := run(`os.exit(4) error("not stopped")`); err != nil || res.Code != 4 {
		t.Errorf("os.exit: %+v %v", res, err)
	}
	if res, err := run(`os.exit(false)`); err != nil || res.Code != 1 {
		t.Errorf("os.exit(false): %+v %v", res, err)
	}
	res, err := run(`
		local out = {}
		local function say(...)
			local t = {}
			for i = 1, select("#", ...) do t[i] = tostring((select(i, ...))) end
			out[#out + 1] = table.concat(t, "\t")
		end
		say(rex.json.encode({x = math.huge}))
		say(rex.json.encode(0/0))
		say(rex.json.encode({f = print}))
		local t = {} t.t = t
		say(rex.json.encode(t))
		local s = {}
		say(rex.json.encode({a = s, b = s}))
		local h = rex.after(math.huge, function() end)
		say(h:active()) h:cancel() say(h:active())
		say(rex.exec({"sh", "-c", "exit 3"}, {timeout = math.huge}).code)
		say(math.huge, -math.huge, tostring(0/0), -0)
		return table.concat(out, "\n")
	`)
	want := "nil\trex.json.encode: cannot encode infinity or NaN as JSON\n" +
		"nil\trex.json.encode: cannot encode infinity or NaN as JSON\n" +
		"nil\trex.json.encode: cannot encode Lua function as JSON\n" +
		"nil\trex.json.encode: cannot encode a table that contains itself\n" +
		"{\"a\":{},\"b\":{}}\n" +
		"true\nfalse\n3\ninf\t-inf\tnan\t-0"
	if err != nil || res.Value != want {
		t.Errorf("got %q %v\nwant %q", res.Value, err, want)
	}
}
