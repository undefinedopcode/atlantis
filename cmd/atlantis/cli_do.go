package main

// atlantis do ACTION [KEY=VALUE...]: perform an action, as rex do does.
//
// A name without a dot is an action init.lua defines (rex.action); a name
// the server knows with a dot is a block's action or method
// (com.superlogical.terminal.reset); both run on the server, with
// client.action. Any other name is a client's own action (client.tab.goto,
// pane.split), performed by the client -C names, else $REX_CLIENT, else the
// only app connected. An init.lua action's rex.client.queue actions go to
// that client too, once it returns.
//
// Arguments are KEY=VALUE pairs typed by the action's schema (n=2 is a
// number where the schema says number, a string where it says string), or
// one JSON object with --args (@FILE, or - for standard input).
//
// A name ending .lua or with a slash, -, or -e LUA is a script, run here
// (cli_doscript.go).

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/pkg/client"
)

func cmdDo(c *cli, args []string) error {
	fs := c.flags("ACTION|SCRIPT.lua|-e LUA|- [KEY=VALUE...] [--args JSON|@FILE|-] [-s SESSION] [-b BLOCK] [--origin ORIGIN] [--json] [--all] [--for DURATION] [--fail-fast]")
	tf := addTargetFlags(fs, false, true)
	argsJSON := fs.String("args", "", "the arguments as a JSON object (@FILE, or - for standard input)")
	origin := fs.String("origin", "cli", "the origin reported: key, palette, api or cli")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	fs.StringVar(origin, "o", "cli", "the origin")
	inline := fs.String("e", "", "a script given inline: the Lua to run")
	all := fs.Bool("all", false, "a script hears every session (and the server's events)")
	forTime := fs.Duration("for", 0, "a script with handlers or timers stops after this long")
	failFast := fs.Bool("fail-fast", false, "a script exits at the first error in a handler or timer")
	words, rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	words = append(words, rest...)
	if *inline != "" {
		return c.doScript(scriptRun{name: "-e", source: *inline, pairs: words, argsJSON: *argsJSON, tf: tf,
			all: *all, forTime: *forTime, failFast: *failFast, asJSON: *asJSON})
	}
	if len(words) == 0 {
		return usageError{"do ACTION|SCRIPT.lua|- [KEY=VALUE...]"}
	}
	name, pairs := words[0], words[1:]
	if isScript(name) {
		r := scriptRun{name: name, pairs: pairs, argsJSON: *argsJSON, tf: tf, all: *all, forTime: *forTime,
			failFast: *failFast, asJSON: *asJSON}
		var data []byte
		if name == "-" {
			data, err = io.ReadAll(c.stdin())
			r.name = "stdin"
		} else {
			data, err = os.ReadFile(name)
			// Named by its absolute path in errors, as rex do names it.
			if abs, aerr := filepath.Abs(name); aerr == nil {
				r.name = abs
			}
			r.dir = filepath.Dir(r.name)
		}
		if err != nil {
			return err
		}
		r.source = string(data)
		return c.doScript(r)
	}
	// A wait of the command's own only if --timeout says so: an action may
	// ask a question and wait for an answer.
	wait := time.Duration(0)
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "timeout" {
			wait = c.timeout
		}
	})
	if *argsJSON != "" && len(pairs) > 0 {
		return usageError{"KEY=VALUE pairs or --args, not both"}
	}
	if c.clientRef == "" {
		c.clientRef = os.Getenv("REX_CLIENT")
	}

	conn, err := c.connect(false)
	if err != nil {
		return err
	}
	defer conn.Close()

	// What it is: one the server runs (init.lua's, a block's), or a client's.
	keymap, err := c.call(conn, "client.keymap", object{"server_actions": "all"})
	if err != nil {
		return err
	}
	var server object
	for _, raw := range list(keymap, "actions") {
		if a := asObject(raw); str(a, "name") == name && str(a, "kind") != "client" {
			server = a
		}
	}
	onServer := server != nil || !strings.Contains(name, ".")

	// The client, for a client action (or an init.lua action's queued ones).
	var target object
	findTarget := func() (object, error) {
		if target == nil {
			target, err = c.appFor(conn, name)
		}
		return target, err
	}

	// The arguments, typed by the action's schema.
	var schema object
	if onServer {
		schema = asObject(server["args"])
	} else {
		cl, err := findTarget()
		if err != nil {
			return err
		}
		declared, listed := cl["actions"].([]any)
		found := false
		for _, raw := range declared {
			if a := asObject(raw); str(a, "name") == name {
				schema, found = asObject(a["args"]), true
			}
		}
		if listed && !found {
			return fmt.Errorf("%s has no action %s (atlantis actions -C %s)", clientName(cl), name, shortID(str(cl, "client_id")))
		}
	}
	actionArgs, err := doArgs(c, *argsJSON, pairs, schema)
	if err != nil {
		return err
	}

	// Where: the session and block given, else where this runs; an init.lua
	// action may have none, a block action needs one.
	var sessionID, blockID string
	asked := deref(tf.session) != "" || deref(tf.block) != "" || os.Getenv("REX_SESSION") != ""
	blockAction := server != nil && strings.Contains(name, ".")
	if asked || onServer {
		t, err := c.target(tf, "", true)
		switch {
		case err == nil:
			t.conn.Close()
			sessionID = t.session.ID
			if t.block != nil {
				blockID = str(t.block, "block_id")
			}
		case asked || blockAction:
			return err
		}
		// client.action wants this connection attached to its session.
		if onServer && sessionID != "" {
			if _, err := c.call(conn, "session.attach", object{"session_id": sessionID}); err != nil {
				return err
			}
		}
	}

	var result any
	if onServer {
		p := object{"action": name, "origin": *origin}
		if actionArgs != nil {
			p["args"] = actionArgs
		}
		if sessionID != "" {
			p["session_id"] = sessionID
			if blockID != "" {
				p["block_id"] = blockID
			}
		}
		r, err := conn.CallTimeout(c.ctx, "client.action", p, wait)
		if err != nil {
			return err
		}
		result = r["result"]
		// What it queued for a client: performed there, in order.
		for _, raw := range list(r, "client_actions") {
			q := asObject(raw)
			cl, err := findTarget()
			if err != nil {
				return fmt.Errorf("%s queued %s: %w", name, str(q, "action"), err)
			}
			pp := object{"client_id": str(cl, "client_id"), "action": str(q, "action"), "origin": *origin}
			if a := asObject(q["args"]); a != nil {
				pp["args"] = a
			}
			addWhere(pp, sessionID, blockID)
			if _, err := c.call(conn, "client.perform", pp); err != nil {
				return fmt.Errorf("%s queued %s: %w", name, str(q, "action"), err)
			}
		}
	} else {
		cl, _ := findTarget()
		p := object{"client_id": str(cl, "client_id"), "action": name, "origin": *origin}
		if actionArgs != nil {
			p["args"] = actionArgs
		}
		addWhere(p, sessionID, blockID)
		if wait > 0 {
			p["timeout_ms"] = wait.Milliseconds()
		}
		r, err := conn.CallTimeout(c.ctx, "client.perform", p, 0)
		if err != nil {
			return err
		}
		// atlantis answers {performed_by, result?}.
		result = r["result"]
	}
	return printResult(c, result, *asJSON)
}

// appFor: the client to perform name on: -C's (or $REX_CLIENT's), else
// the only app connected.
func (c *cli) appFor(conn *client.Conn, name string) (object, error) {
	clients, err := listClients(c, conn)
	if err != nil {
		return nil, err
	}
	if c.clientRef != "" {
		return c.findClient(conn, clients, c.clientRef)
	}
	var apps []object
	for _, cl := range clients {
		if shownClient(cl, conn) {
			apps = append(apps, cl)
		}
	}
	switch len(apps) {
	case 1:
		return apps[0], nil
	case 0:
		return nil, fmt.Errorf("no app is connected to perform %s", name)
	}
	return nil, usageError{"which client? -C CLIENT or REX_CLIENT (atlantis client ls)"}
}

func addWhere(p object, sessionID, blockID string) {
	if sessionID != "" {
		p["session_id"] = sessionID
	}
	if blockID != "" {
		p["block_id"] = blockID
	}
}

// printResult: nothing for none; text as it is; anything else as JSON.
func printResult(c *cli, result any, asJSON bool) error {
	if asJSON {
		return c.printJSON(result)
	}
	switch v := result.(type) {
	case nil:
		return nil
	case string:
		fmt.Fprintln(c.out, v)
		return nil
	}
	return c.printJSON(result)
}

// doArgs: --args's object, or the pairs typed by the schema's properties.
func doArgs(c *cli, raw string, pairs []string, schema object) (object, error) {
	if raw != "" {
		var data []byte
		switch {
		case raw == "-":
			b, err := io.ReadAll(c.stdin())
			if err != nil {
				return nil, err
			}
			data = b
		case strings.HasPrefix(raw, "@"):
			b, err := os.ReadFile(raw[1:])
			if err != nil {
				return nil, err
			}
			data = b
		default:
			data = []byte(raw)
		}
		var o object
		if err := json.Unmarshal(data, &o); err != nil || o == nil {
			return nil, usageError{"--args is a JSON object"}
		}
		return o, nil
	}
	if len(pairs) == 0 {
		return nil, nil
	}
	props := asObject(schema["properties"])
	out := object{}
	for _, pair := range pairs {
		key, value, ok := strings.Cut(pair, "=")
		if !ok || key == "" {
			return nil, usageError{fmt.Sprintf("%q isn't KEY=VALUE", pair)}
		}
		v, err := typedValue(value, asObject(props[key])["type"])
		if err != nil {
			return nil, usageError{fmt.Sprintf("%s: %v", key, err)}
		}
		out[key] = v
	}
	return out, nil
}

// typedValue: a value as its schema type says (one of several: the first
// that fits, a string last); no type, as written (a string).
func typedValue(s string, t any) (any, error) {
	var types []string
	switch v := t.(type) {
	case string:
		types = []string{v}
	case []any:
		for _, x := range v {
			types = append(types, fmt.Sprint(x))
		}
	}
	if len(types) == 0 {
		return s, nil
	}
	var want []string
	for _, typ := range types {
		switch typ {
		case "integer":
			if n, err := strconv.ParseInt(s, 10, 64); err == nil {
				return n, nil
			}
		case "number":
			if n, err := strconv.ParseFloat(s, 64); err == nil {
				return n, nil
			}
		case "boolean":
			if b, err := strconv.ParseBool(s); err == nil {
				return b, nil
			}
		case "null":
			if s == "null" {
				return nil, nil
			}
		case "array", "object":
			var v any
			if err := json.Unmarshal([]byte(s), &v); err == nil {
				if _, isArr := v.([]any); (typ == "array") == isArr {
					if _, isObj := v.(map[string]any); typ == "array" || isObj {
						return v, nil
					}
				}
			}
		case "string":
			continue
		}
		want = append(want, typ)
	}
	for _, typ := range types {
		if typ == "string" {
			return s, nil
		}
	}
	return nil, fmt.Errorf("%q isn't %s", s, strings.Join(want, " or "))
}
