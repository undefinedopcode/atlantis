package config

import (
	"context"
	"strings"
	"testing"
)

// rex.action's checks, in Rex's words (rex config check, Rex 1.0.2).
func TestActionChecks(t *testing.T) {
	c := Load(write(t, map[string]string{"init.lua": `
rex.action{name="a.b", title="T", run=function() end}
rex.action{name="Ab", title="T", run=function() end}
rex.action{name="nt", run=function() end}
rex.action{title="T", run=function() end}
rex.action{name="nr", title="T"}
rex.action{name="ok1", title="T", run=function() return 1 end, bogus=1}
rex.action{name="ok1", title="T2", run=function() return 2 end}
rex.action("x")
rex.action{name="k2", title="T", category=5, run=function() end}
rex.action{name="k3", title="T", repeats="yes", run=function() end}
rex.action{name="k5", title="", run=function() end}
rex.action{[1]="x", name="k8", title="T", run=function() end}
rex.action{name="s1", title="T", run=function() end, args={x="string??"}}
rex.action{name="s2", title="T", run=function() end, args={x={type="string"}}}
rex.action{name="s3", title="T", run=function() end, args={type="object"}, repeats=true}
`}), t.Logf)
	if c.Err != nil {
		t.Fatal(c.Err)
	}
	var got []string
	for _, d := range c.Diagnostics {
		d := d.(object)
		got = append(got, d["severity"].(string)+" "+d["message"].(string))
	}
	want := []string{
		`error rex.action: action name "a.b": a dotted name belongs to a client or a block type`,
		`error rex.action: action name "Ab" must match [a-z0-9_]+`,
		`error rex.action: field "title" is required`,
		`error rex.action: field "name" is required`,
		`error rex.action: field "run" is required`,
		`warning rex.action: field "bogus" is not supported by this version of Rex and was ignored`,
		`warning action "ok1" is already defined at ` + c.Path + `:7, so this definition replaces it`,
		`error rex.action: expected a table, got string`,
		`error rex.action: field "category" must be a string, got number`,
		`error rex.action: field "repeats" must be a boolean, got string`,
		`error rex.action: field "title" is required`,
		`error rex.action: field names must be strings, got number`,
		`error rex.action: field "args": unknown shorthand type "string??" for "x"`,
		`error rex.action: field "args": shorthand type for "x" must be a string, got table`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(c.Actions) != 2 || c.Actions[0].Record["title"] != "T2" || c.Actions[1].Record["repeats"] != true {
		t.Errorf("actions %v", c.Actions)
	}
}

// init.lua's rex.invoke: its own actions only, a result and nil, nested
// at most 16 deep; an action's body can't yield, a coroutine it makes can;
// rex.action only while the file loads.
func TestActionInvoke(t *testing.T) {
	c := Load(write(t, map[string]string{"init.lua": `
rex.action{name="five", title="T", run=function() return 5 end}
rex.action{name="inv", title="T", run=function(ctx, args)
	local r, e = rex.invoke(args.n or "five")
	return {r = r, e = e, n = select("#", rex.invoke("five"))}
end}
rex.action{name="deep", title="T", run=function(ctx, args)
	local d = (args.d or 0) + 1
	local r, e = rex.invoke("deep", {d = d})
	if r == nil then return {depth = d, e = e} end
	return r
end}
rex.action{name="raise", title="T", run=function() error("boom") end}
rex.action{name="y", title="T", run=function() coroutine.yield() end}
rex.action{name="py", title="T", run=function() return {pcall(coroutine.yield)} end}
rex.action{name="co", title="T", run=function()
	local co = coroutine.wrap(function() coroutine.yield(1) return 2 end)
	return {co(), co()}
end}
rex.action{name="late", title="T", run=function() rex.action{name="x", title="T", run=function() end} end}
`}), t.Logf)
	if c.Err != nil {
		t.Fatal(c.Err)
	}
	defer c.Close()
	run := func(name string, args object) (any, error) {
		return c.Run(context.Background(), name, object{}, args, &host{})
	}
	r, err := run("inv", nil)
	if m, _ := r.(map[string]any); err != nil || m["r"] != 5.0 || m["n"] != 2.0 {
		t.Errorf("inv: %v %v", r, err)
	}
	r, _ = run("inv", object{"n": "nosuch"})
	if m, _ := r.(map[string]any); m["e"] != `unknown action "nosuch"` {
		t.Errorf("unknown: %v", r)
	}
	r, _ = run("inv", object{"n": "raise"})
	if m, _ := r.(map[string]any); m["e"] != c.Path+":13: boom" {
		t.Errorf("raise inside: %v", r)
	}
	r, _ = run("deep", nil)
	if m, _ := r.(map[string]any); m["depth"] != 16.0 || m["e"] != c.Path+`:9: rex.invoke: recursion limit 16 exceeded invoking "deep"` {
		t.Errorf("deep: %v", r)
	}
	if _, err := run("raise", nil); err == nil || err.Error() != "init.lua:13: boom" {
		t.Errorf("raise: %v", err)
	}
	if _, err := run("y", nil); err == nil || err.Error() != "init.lua:14: "+msgYieldBody {
		t.Errorf("yield: %v", err)
	}
	r, _ = run("py", nil)
	if l, _ := r.([]any); len(l) != 2 || l[0] != false || l[1] != c.Path+":15: "+msgYieldBody {
		t.Errorf("pcall yield: %v", r)
	}
	r, err = run("co", nil)
	if l, _ := r.([]any); err != nil || len(l) != 2 || l[0] != 1.0 || l[1] != 2.0 {
		t.Errorf("coroutine: %v %v", r, err)
	}
	if _, err := run("late", nil); err == nil || err.Error() != "init.lua:20: "+msgActionLate {
		t.Errorf("late: %v", err)
	}
}
