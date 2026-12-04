package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/pkg/client"
)

// connectEvents: a connection that keeps the events it hears.
func (c *cli) connectEvents() (*client.Conn, error) {
	ep, err := client.ParseEndpoint(c.server, defaultSocket())
	if err != nil {
		return nil, err
	}
	return client.Dial(c.ctx, ep, client.Options{Timeout: c.timeout, Events: 4096, TailnetVia: defaultSocket()})
}

// events: what happens on the server, a line each, until interrupted.
func cmdEvents(c *cli, args []string) error {
	fs := c.flags("[-s SESSION] [--all] [--json]")
	tf := addTargetFlags(fs, false, false)
	all := fs.Bool("all", false, "every session's events, and clients joining, changing and leaving")
	asJSON := fs.Bool("json", false, "NDJSON: each event, {type, payload}, as rex events prints it")
	if words, _, err := parse(fs, args); err != nil {
		return err
	} else if len(words) > 0 {
		return usageError{"events takes no arguments"}
	}
	conn, err := c.connectEvents()
	if err != nil {
		return err
	}
	defer conn.Close()
	scope := object{"event_scope": "session"} // Rex requires it
	if *all {
		scope["event_scope"] = "all"
	}
	if _, err := c.call(conn, "session.attach_all", scope); err != nil {
		return err
	}
	if ref := deref(tf.session); ref != "" {
		sessions, err := listSessions(c, conn)
		if err != nil {
			return err
		}
		s, err := c.findSession(conn, sessions, ref)
		if err != nil {
			return err
		}
		if _, err := c.call(conn, "session.attach", object{"session_id": s.ID}); err != nil {
			return err
		}
	}
	for {
		select {
		case <-c.ctx.Done():
			return nil
		case m, ok := <-conn.Events():
			if !ok {
				fmt.Fprintf(c.err, "atlantis events: %v\n", conn.Err())
				return exitError{1}
			}
			if *asJSON {
				// The event itself, without the control message around it (its
				// seq), as rex events --json prints it: type first.
				p := asObject(m["payload"])
				data, _ := json.Marshal(struct {
					Type    any `json:"type"`
					Payload any `json:"payload"`
				}{p["type"], p["payload"]})
				fmt.Fprintf(c.out, "%s\n", data)
				continue
			}
			fmt.Fprintln(c.out, eventLine(m))
		}
	}
}

// eventLine: "15:04:05.000 session_created {…}", a session's events with
// the session's short id.
func eventLine(m object) string {
	p := asObject(m["payload"])
	kind, payload := str(p, "type"), asObject(p["payload"])
	prefix := time.Now().Format("15:04:05.000") + " "
	if kind == "session_event" {
		ev := asObject(payload["event"])
		kind = shortID(str(payload, "session_id")) + " " + str(ev, "type")
		payload = asObject(ev["payload"])
		if str(ev, "type") == "block_event" { // a terminal's: its name
			kind += " " + str(payload, "name")
			inner := asObject(payload["payload"])
			payload = object{"block_id": payload["block_id"]}
			for k, v := range inner {
				payload[k] = v
			}
		}
	}
	data, _ := json.Marshal(payload)
	if len(data) > 400 {
		data = append(data[:400], "…"...)
	}
	return prefix + kind + " " + string(data)
}

// wait: until a block's program ends (its exit status is wait's), or a
// window or session goes.
func cmdWait(c *cli, args []string) error {
	fs := c.flags("TARGET [-s SESSION] [--for DURATION] [--json]")
	tf := addTargetFlags(fs, false, false)
	limit := fs.Duration("for", 0, "give up after this long (exit 1)")
	asJSON := fs.Bool("json", false, "the outcome as JSON")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) != 1 {
		return usageError{"wait for what? (a block, window or session)"}
	}
	conn, err := c.connectEvents()
	if err != nil {
		return err
	}
	defer conn.Close()
	sessions, err := listSessions(c, conn)
	if err != nil {
		return err
	}
	if ref := deref(tf.session); ref != "" {
		s, err := c.findSession(conn, sessions, ref)
		if err != nil {
			return err
		}
		sessions = []sessionRef{s}
	}
	// Attached first, so nothing that happens from here is missed.
	views := map[string]object{}
	for _, s := range sessions {
		if r, err := c.call(conn, "session.attach", object{"session_id": s.ID}); err == nil {
			views[s.ID] = asObject(r["view"])
		}
	}
	kind, sessionID, id, label, err := c.findAnyTarget(conn, sessions, views, words[0], deref(tf.session) != "")
	if err != nil {
		return err
	}
	var timeout <-chan time.Time
	if *limit > 0 {
		timer := time.NewTimer(*limit)
		defer timer.Stop()
		timeout = timer.C
	}
	report := func(code int, how string) error {
		if *asJSON {
			out := object{"kind": kind, "id": id, "label": label, "ended": how}
			if kind == "block" {
				out["exit_code"] = code
			}
			c.printJSON(out)
		} else if c.verbose {
			fmt.Fprintf(c.err, "%s %s %s\n", kind, shortID(id), how)
		}
		if code != 0 {
			return exitError{code}
		}
		return nil
	}
	for {
		select {
		case <-c.ctx.Done():
			return c.ctx.Err()
		case <-timeout:
			fmt.Fprintf(c.err, "atlantis wait: %s %s still there after %s\n", kind, shortID(id), *limit)
			return exitError{1}
		case m, ok := <-conn.Events():
			if !ok {
				return fmt.Errorf("the server went away: %v", conn.Err())
			}
			p := asObject(m["payload"])
			payload := asObject(p["payload"])
			switch str(p, "type") {
			case "session_destroyed":
				if str(payload, "session_id") == sessionID {
					// A block's status is unknown if it went with its session.
					return report(map[bool]int{true: 1, false: 0}[kind == "block"], "its session ended")
				}
			case "session_event":
				if str(payload, "session_id") != sessionID {
					continue
				}
				ev := asObject(payload["event"])
				evp := asObject(ev["payload"])
				switch str(ev, "type") {
				case "block_event":
					if kind == "block" && str(evp, "block_id") == id && str(evp, "name") == "child_exited" {
						code, _ := asObject(evp["payload"])["exit_code"].(float64)
						return report(exitStatus(int(code)), "exited")
					}
				case "block_closed":
					if kind == "block" && str(evp, "block_id") == id {
						return report(1, "closed") // closed before its program ended
					}
				case "session_view_changed":
					if kind == "window" {
						r, err := c.call(conn, "session.view", object{"session_id": sessionID})
						if err != nil {
							continue
						}
						gone := true
						for _, w := range list(r, "windows") {
							if str(w, "window_id") == id {
								gone = false
							}
						}
						if gone {
							return report(0, "closed")
						}
					}
				}
			}
		}
	}
}

// exitStatus: a program's exit code as a process's status (0-255).
func exitStatus(code int) int {
	if code < 0 {
		return 1
	}
	return code % 256
}

// findAnyTarget: a block, window or session (with -s, a block or window
// in it) by the server's rules; if it finds nothing, the command line's.
func (c *cli) findAnyTarget(conn *client.Conn, sessions []sessionRef, views map[string]object, ref string,
	scoped bool) (kind, sessionID, id, label string, err error) {
	kinds, scope := []string{"block", "window", "session"}, object(nil)
	if scoped {
		kinds, scope = []string{"block", "window"}, sessionScope(sessions[0].ID)
	}
	t, err := c.resolveTarget(conn, kinds, ref, scope)
	switch code := client.Code(err); {
	case err == nil:
		kind = str(t, "kind")
		return kind, str(t, "session_id"), str(t, kind+"_id"), str(t, "label"), nil
	case code != kinds[0]+"_not_found" && code != "method_not_found":
		return "", "", "", "", err
	}
	return findTarget(sessions, views, ref)
}

// findTarget: a block, window or session by id, label or position; an id
// with its kind ("block:…") says which it is.
func findTarget(sessions []sessionRef, views map[string]object, ref string) (kind, sessionID, id, label string, err error) {
	type found struct{ kind, session, id, label string }
	var exact, loose []found
	try := func(k, sid string, items []sessionRef) {
		r, err := resolveRef(k, items, ref)
		if err != nil {
			return
		}
		f := found{k, sid, r.ID, r.Label}
		if r.ID == ref || r.ID == k+":"+ref {
			exact = append(exact, f)
		} else {
			loose = append(loose, f)
		}
	}
	for _, s := range sessions {
		view := views[s.ID]
		try("block", s.ID, blockRefs(view, nil))
		try("window", s.ID, windowRefs(list(view, "windows")))
	}
	// Positions are for windows and blocks within a session; for sessions
	// only by id or label.
	if _, numErr := fmt.Sscanf(ref, "%d", new(int)); numErr != nil || len(sessions) == 1 {
		if r, err := resolveRef("session", sessions, ref); err == nil {
			f := found{"session", r.ID, r.ID, r.Label}
			if r.ID == ref || r.ID == "session:"+ref {
				exact = append(exact, f)
			} else {
				loose = append(loose, f)
			}
		}
	}
	pick := exact
	if len(pick) == 0 {
		pick = loose
	}
	switch len(pick) {
	case 1:
		return pick[0].kind, pick[0].session, pick[0].id, pick[0].label, nil
	case 0:
		return "", "", "", "", &client.Error{Code: "not_found", Message: fmt.Sprintf("no block, window or session %q", ref)}
	}
	var what []string
	for _, f := range pick {
		what = append(what, f.kind+" "+shortID(f.id))
	}
	return "", "", "", "", fmt.Errorf("%q could be %s: give an id", ref, strings.Join(what, ", "))
}

// ---- api. -------------------------------------------------------------------

// api call METHOD [ARGS]: any method, its answer as JSON.
func cmdAPICall(c *cli, args []string) error {
	fs := c.flags("METHOD [ARGS] [-s SESSION]   (ARGS: a JSON object, @FILE, or - for standard input)")
	tf := addTargetFlags(fs, false, false)
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) < 1 || len(words) > 2 {
		return usageError{"api call METHOD [ARGS]"}
	}
	payload := object{}
	if len(words) == 2 {
		if payload, err = c.readJSONArg(words[1]); err != nil {
			return err
		}
	}
	conn, err := c.connect(false)
	if err != nil {
		return err
	}
	defer conn.Close()
	// With -s, the session's id, and the connection attached to it (as
	// most session methods need).
	if ref := deref(tf.session); ref != "" {
		sessions, err := listSessions(c, conn)
		if err != nil {
			return err
		}
		s, err := c.findSession(conn, sessions, ref)
		if err != nil {
			return err
		}
		if _, err := c.call(conn, "session.attach", object{"session_id": s.ID}); err != nil {
			return err
		}
		if _, ok := payload["session_id"]; !ok {
			payload["session_id"] = s.ID
		}
	} else if sid := str(payload, "session_id"); sid != "" {
		c.call(conn, "session.attach", object{"session_id": sid}) // if it fails, the call says why
	}
	method := words[0]
	r, err := conn.CallTimeout(c.ctx, method, payload, 0)
	if err != nil {
		var e *client.Error
		if errors.As(err, &e) {
			c.printJSONTo(c.err, object{"error": object{"code": e.Code, "message": e.Message}})
			return exitError{1}
		}
		return err
	}
	return c.printJSONTo(c.out, r)
}

// readJSONArg: a JSON object, @FILE, or - (standard input).
func (c *cli) readJSONArg(arg string) (object, error) {
	var data []byte
	var err error
	switch {
	case arg == "-":
		data, err = io.ReadAll(c.stdin())
	case strings.HasPrefix(arg, "@"):
		data, err = os.ReadFile(arg[1:])
	default:
		data = []byte(arg)
	}
	if err != nil {
		return nil, err
	}
	var o object
	if err := json.Unmarshal(data, &o); err != nil || o == nil {
		return nil, usageError{fmt.Sprintf("ARGS must be a JSON object: %v", err)}
	}
	return o, nil
}

// printJSONTo: indented to a terminal, one line otherwise.
func (c *cli) printJSONTo(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if f, ok := w.(*os.File); ok && isTerminal(f) {
		var buf bytes.Buffer
		json.Indent(&buf, data, "", "  ")
		data = buf.Bytes()
	}
	_, err = fmt.Fprintf(w, "%s\n", data)
	return err
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// catalogue: the server's help.all; block types' methods as well, by their
// full names.
func (c *cli) catalogue() (methods []object, err error) {
	conn, err := c.connect(false)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	r, err := c.call(conn, "help.all", nil)
	if err != nil {
		if client.Code(err) == "method_not_found" {
			return nil, errors.New("this server has no API catalogue (help.all)")
		}
		return nil, err
	}
	methods = list(r, "methods")
	for _, t := range list(r, "block_types") {
		for _, m := range list(t, "methods") {
			m = cloneObject(m)
			m["name"] = str(asObject(m["invoke"]), "method")
			m["block_type"] = str(t, "creator")
			if m["input_schema"] == nil {
				m["input_schema"] = m["args_schema"]
			}
			methods = append(methods, m)
		}
	}
	sort.Slice(methods, func(i, j int) bool { return str(methods[i], "name") < str(methods[j], "name") })
	return methods, nil
}

func cloneObject(o object) object {
	out := make(object, len(o))
	for k, v := range o {
		out[k] = v
	}
	return out
}

// api list: every method, block methods included.
func cmdAPIList(c *cli, args []string) error {
	fs := c.flags("[-q] [--json]")
	quiet := fs.Bool("q", false, "names only")
	asJSON := fs.Bool("json", false, "the catalogue's entries")
	if words, _, err := parse(fs, args); err != nil {
		return err
	} else if len(words) > 0 {
		return usageError{"api list takes no arguments (api describe METHOD for one)"}
	}
	methods, err := c.catalogue()
	if err != nil {
		return err
	}
	if *asJSON {
		return c.printJSON(object{"methods": methods})
	}
	tw := c.table()
	for _, m := range methods {
		if *quiet {
			fmt.Fprintln(c.out, str(m, "name"))
			continue
		}
		desc := str(m, "description")
		if i := strings.IndexAny(desc, ".\n"); i > 0 {
			desc = desc[:i]
		}
		fmt.Fprintf(tw, "%s\t%s\n", str(m, "name"), desc)
	}
	return tw.Flush()
}

// api describe METHOD: its description and schemas.
func cmdAPIDescribe(c *cli, args []string) error {
	fs := c.flags("METHOD [--json]")
	asJSON := fs.Bool("json", false, "the catalogue's entry")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) != 1 {
		return usageError{"api describe METHOD"}
	}
	methods, err := c.catalogue()
	if err != nil {
		return err
	}
	name := words[0]
	var m object
	var near []string
	for _, x := range methods {
		n := str(x, "name")
		if n == name || n == terminalMethods+name {
			m = x
			break
		}
		if strings.Contains(n, name) {
			near = append(near, n)
		}
	}
	if m == nil {
		msg := fmt.Sprintf("no method %q", name)
		if len(near) > 0 && len(near) <= 8 {
			msg += " (" + strings.Join(near, ", ") + "?)"
		}
		return &client.Error{Code: "method_not_found", Message: msg}
	}
	if *asJSON {
		return c.printJSON(m)
	}
	fmt.Fprintf(c.out, "%s\n", str(m, "name"))
	if d := str(m, "description"); d != "" {
		fmt.Fprintf(c.out, "\n  %s\n", d)
	}
	if bt := str(m, "block_type"); bt != "" {
		fmt.Fprintf(c.out, "\n  A block method: {session_id, block_id, args}, args as below.\n")
	}
	if m["local"] == true {
		fmt.Fprintf(c.out, "\n  Local callers only (the Unix socket).\n")
	}
	for _, s := range []struct{ title, key string }{{"input", "input_schema"}, {"output", "output_schema"}} {
		if schema := m[s.key]; schema != nil {
			data, _ := json.MarshalIndent(schema, "  ", "  ")
			fmt.Fprintf(c.out, "\n  %s:\n  %s\n", s.title, data)
		}
	}
	return nil
}
