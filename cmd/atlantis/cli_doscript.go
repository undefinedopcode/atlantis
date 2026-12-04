package main

// atlantis do SCRIPT.lua | -e LUA | - [KEY=VALUE...]: run a Lua script
// here, against the server, as rex do does (pkg/config/doscript.go
// has its API). It acts on the session and block it runs in, or -s / -b's;
// handlers hear that session, or every one with --all.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/pkg/client"
	"github.com/undefinedopcode/atlantis/pkg/config"
)

type scriptRun struct {
	name, source, dir string
	pairs             []string
	argsJSON          string
	tf                targetFlags
	all, failFast     bool
	asJSON            bool
	forTime           time.Duration
}

// isScript: a file (.lua, or a path) or standard input, as rex do tells
// them from action names.
func isScript(name string) bool {
	return name == "-" || strings.HasSuffix(name, ".lua") || strings.ContainsAny(name, `/\`)
}

func (c *cli) doScript(r scriptRun) error {
	if r.argsJSON != "" && len(r.pairs) > 0 {
		return usageError{"KEY=VALUE pairs or --args, not both"}
	}
	var args object
	var err error
	if r.argsJSON != "" {
		if args, err = doArgs(c, r.argsJSON, nil, nil); err != nil {
			return err
		}
	} else if args, err = scriptArgs(r.pairs); err != nil {
		return err
	}
	if c.clientRef == "" {
		c.clientRef = os.Getenv("REX_CLIENT")
	}

	// Where it runs: the session and block given, else the ones it runs in.
	var sessionID, sessionLabel, blockID string
	asked := deref(r.tf.session) != "" || deref(r.tf.block) != ""
	if t, err := c.target(r.tf, "", true); err == nil {
		t.conn.Close()
		sessionID, sessionLabel = t.session.ID, t.session.Label
		if t.block != nil {
			blockID = str(t.block, "block_id")
		}
	} else if asked {
		return err
	}

	conn, err := c.connectEvents()
	if err != nil {
		return err
	}
	defer conn.Close()
	scope := object{"event_scope": "session"}
	if r.all {
		scope["event_scope"] = "all"
	}
	if _, err := c.call(conn, "session.attach_all", scope); err != nil {
		return err
	}
	attached := map[string]bool{}
	attach := func(sid string) error {
		if sid == "" || attached[sid] {
			return nil
		}
		if _, err := c.call(conn, "session.attach", object{"session_id": sid}); err != nil {
			return err
		}
		attached[sid] = true
		return nil
	}
	if err := attach(sessionID); err != nil {
		return err
	}

	var app object
	queue := func(_ context.Context, action string, args object, sid, bid string) error {
		if app == nil {
			a, err := c.appFor(conn, action)
			if err != nil {
				return err
			}
			app = a
		}
		p := object{"client_id": str(app, "client_id"), "action": action, "origin": "api"}
		if args != nil {
			p["args"] = args
		}
		addWhere(p, sid, bid)
		_, err := c.call(conn, "client.perform", p)
		return err
	}
	invoke := func(ctx context.Context, name string, args object, sid, bid string) (any, error) {
		if err := attach(sid); err != nil {
			return nil, err
		}
		p := object{"action": name, "origin": "api", "args": args}
		addWhere(p, sid, bid)
		reply, err := conn.CallTimeout(ctx, "client.action", p, 0)
		if err != nil {
			return nil, err
		}
		for _, raw := range list(reply, "client_actions") {
			q := asObject(raw)
			if err := queue(ctx, str(q, "action"), asObject(q["args"]), sid, bid); err != nil {
				return nil, fmt.Errorf("%s queued %s: %w", name, str(q, "action"), err)
			}
		}
		return reply["result"], nil
	}

	res, err := config.Do(c.ctx, config.DoOptions{
		Name: r.name, Source: r.source, Dir: r.dir, Args: args,
		SessionID: sessionID, SessionLabel: sessionLabel, BlockID: blockID, All: r.all,
		Host:   &scriptHost{c: c, conn: conn, queue: queue, attach: attach},
		Events: conn.Events(), Invoke: invoke, Queue: queue,
		Status:     func(line string) { fmt.Fprintln(c.err, line) },
		Failed:     func(msg string) { fmt.Fprintln(c.err, "Error: "+msg) },
		Diagnostic: func(severity, msg string) { fmt.Fprintln(c.err, severity+" "+msg) },
		FailFast:   r.failFast, For: r.forTime,
	})
	if err != nil {
		fmt.Fprintln(c.err, "Error: "+err.Error())
		return exitError{1}
	}
	if res.Returned && res.Value != nil {
		if r.asJSON {
			c.printJSON(res.Value)
		} else {
			data, _ := json.Marshal(res.Value)
			fmt.Fprintf(c.out, "%s\n", data)
		}
	}
	if res.Code != 0 {
		return exitError{res.Code}
	}
	return nil
}

// scriptArgs: KEY=VALUE pairs typed by how the value is written (a
// number, true or false, else a string), as rex do types a script's.
func scriptArgs(pairs []string) (object, error) {
	out := object{}
	for _, pair := range pairs {
		key, value, ok := strings.Cut(pair, "=")
		if !ok || key == "" {
			return nil, usageError{fmt.Sprintf("%q isn't KEY=VALUE", pair)}
		}
		switch {
		case value == "true" || value == "false":
			out[key] = value == "true"
		default:
			if n, err := strconv.ParseFloat(value, 64); err == nil && strings.TrimSpace(value) == value {
				out[key] = n
			} else {
				out[key] = value
			}
		}
	}
	return out, nil
}

// scriptHost is the script's way to the server: its calls go over the
// command line's connection, as the command line.
type scriptHost struct {
	c      *cli
	conn   *client.Conn
	queue  func(context.Context, string, object, string, string) error
	attach func(sid string) error
}

// Call attaches to the session a call names first (once), as the server
// wants of a caller, so a handler can act on any session it hears.
func (h *scriptHost) Call(ctx context.Context, method string, payload object) (any, error) {
	if sid, _ := payload["session_id"].(string); sid != "" && method != "session.attach" {
		h.attach(sid)
	}
	return h.conn.Call(ctx, method, payload)
}

func (h *scriptHost) Perform(ctx context.Context, action string, args object) (any, error) {
	return nil, h.queue(ctx, action, args, "", "")
}

func (h *scriptHost) Prompt(context.Context, object) (object, error) {
	return nil, &client.Error{Code: "unsupported", Message: "a script can't ask: rex.ui works in init.lua's actions"}
}

func (h *scriptHost) Logf(format string, a ...any) {
	fmt.Fprintf(h.c.err, format+"\n", a...)
}
