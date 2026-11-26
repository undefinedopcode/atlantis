package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/undefinedopcode/atlantis/internal/client"
)

const shellFlavor = "com.superlogical.terminal.shell"

// ls: the sessions, with their windows, blocks and the clients attached.
func cmdLs(c *cli, args []string) error {
	fs := c.flags("[--json] [-q] [--short=false]")
	asJSON := fs.Bool("json", false, "as JSON")
	quiet := fs.Bool("q", false, "ids only")
	fs.BoolVar(quiet, "quiet", false, "ids only")
	short := fs.Bool("short", true, "short ids (--short=false: whole ones)")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) > 0 {
		return usageError{"ls takes no arguments"}
	}
	conn, err := c.connect(true)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Who is attached where, before this connection attaches to look.
	attached := map[string]int{}
	if r, err := c.call(conn, "client.list", nil); err == nil {
		for _, cl := range list(r, "clients") {
			if !shownClient(cl, conn) {
				continue
			}
			ids, _ := cl["attached_session_ids"].([]any)
			for _, id := range ids {
				if s, ok := id.(string); ok {
					attached[s]++
				}
			}
		}
	}
	sessions, err := listSessions(c, conn)
	if err != nil {
		return err
	}
	if *quiet {
		for _, s := range sessions {
			fmt.Fprintln(c.out, idText(s.ID, *short))
		}
		return nil
	}
	rows := []object{}
	for _, s := range sessions {
		row := object{"session_id": s.ID, "label": s.Label, "clients": attached[s.ID]}
		if r, err := c.call(conn, "session.attach", object{"session_id": s.ID}); err == nil {
			windows, blocks := viewBlocks(object(asObject(r["view"])))
			n := 0
			for _, b := range blocks {
				n += len(b)
			}
			row["windows"], row["blocks"] = len(windows), n
		}
		rows = append(rows, row)
	}
	if *asJSON {
		return c.printJSON(object{"sessions": rows})
	}
	if len(rows) == 0 {
		fmt.Fprintln(c.err, "no sessions")
		return nil
	}
	here := os.Getenv("REX_SESSION")
	tw := c.table()
	fmt.Fprintln(tw, "ID\tLABEL\tWINDOWS\tBLOCKS\tCLIENTS\t")
	for _, r := range rows {
		mark := ""
		if r["session_id"] == here {
			mark = "  (here)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%v\t%v\t%v\t%s\n", idText(str(r, "session_id"), *short), str(r, "label"),
			r["windows"], r["blocks"], r["clients"], mark)
	}
	return tw.Flush()
}

// shownClient: another client, connected, and not a command line's.
func shownClient(cl map[string]any, conn *client.Conn) bool {
	return str(cl, "client_id") != conn.ClientID() && str(cl, "connection_state") == "connected" &&
		str(asObject(cl["info"]), "kind") != "cli"
}

func idText(id string, short bool) string {
	if short {
		return shortID(id)
	}
	return id
}

func asObject(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// new: a session with one window, a shell (or COMMAND) in it.
func cmdNew(c *cli, args []string) error {
	fs := c.flags("[LABEL] [flags] [-- COMMAND...]")
	cwd := fs.String("cwd", "", "the directory to start in (default home)")
	fs.StringVar(cwd, "c", "", "the directory to start in")
	keepOpen := fs.Bool("keep-open", false, "keep the block when its program ends")
	shell := fs.String("shell", "", "the shell (none: run COMMAND itself, not with the shell)")
	window := fs.String("window", "", "the first window's label")
	asJSON := fs.Bool("json", false, "as JSON")
	words, command, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) > 1 {
		return usageError{"one label (quote it if it has spaces), then -- COMMAND"}
	}
	opts := object{}
	if *cwd != "" {
		abs, err := filepath.Abs(*cwd)
		if err != nil {
			return err
		}
		if c.server == "" { // here: check it, as the server will
			if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
				return fmt.Errorf("%s isn't a directory", abs)
			}
		}
		opts["cwd"] = abs
	} else if c.server == "" {
		if wd, err := os.Getwd(); err == nil {
			opts["cwd"] = wd
		}
	}
	if *shell != "" {
		opts["shell"] = *shell
	}
	if len(command) > 0 {
		if *shell == "none" {
			opts["command"] = toAny(command)
		} else {
			opts["command"] = shellJoin(command)
		}
	} else if *shell == "none" {
		return usageError{"--shell none needs a COMMAND"}
	}
	if *keepOpen {
		opts["exit"] = object{"on_completion": false}
	}
	block := object{"flavor": shellFlavor, "options": opts}
	spec := object{"layout": object{"block": block}}
	if *window != "" {
		spec["window_label"] = *window
	}
	payload := object{"initial_windows": []any{spec}}
	if len(words) == 1 {
		payload["label"] = words[0]
	}
	conn, err := c.connect(true)
	if err != nil {
		return err
	}
	defer conn.Close()
	r, err := c.call(conn, "session.create", payload)
	if err != nil {
		return err
	}
	if *asJSON {
		return c.printJSON(r)
	}
	s := asObject(r["session"])
	fmt.Fprintf(c.out, "%s\t%s\n", shortID(str(r, "session_id")), str(s, "label"))
	return nil
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// shellJoin quotes words for sh -c.
func shellJoin(words []string) string {
	if len(words) == 1 {
		return words[0] // one argument: a command line already ("ls -l | less")
	}
	out := make([]string, len(words))
	for i, w := range words {
		if w != "" && strings.IndexFunc(w, func(r rune) bool {
			return !(r == '-' || r == '_' || r == '.' || r == '/' || r == '=' || r == ':' || r == ',' || r == '+' || r == '@' ||
				r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
		}) < 0 {
			out[i] = w
		} else {
			out[i] = "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
		}
	}
	return strings.Join(out, " ")
}

// kill: end sessions (and everything running in them).
func cmdKill(c *cli, args []string) error {
	fs := c.flags("SESSION...")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) == 0 {
		return usageError{"which sessions? (atlantis ls)"}
	}
	conn, err := c.connect(false)
	if err != nil {
		return err
	}
	defer conn.Close()
	sessions, err := listSessions(c, conn)
	if err != nil {
		return err
	}
	// All found before any goes: positions and labels shift.
	var targets []sessionRef
	for _, w := range words {
		s, err := resolveSession(sessions, w)
		if err != nil {
			return err
		}
		targets = append(targets, s)
	}
	failed := false
	for _, s := range targets {
		_, err := c.call(conn, "session.attach", object{"session_id": s.ID})
		if err == nil {
			_, err = c.call(conn, "session.destroy", object{"session_id": s.ID})
		}
		if err != nil && client.Code(err) != "session_not_found" {
			fmt.Fprintf(c.err, "atlantis %s: %s: %v\n", c.name, shortID(s.ID), err)
			failed = true
		}
	}
	if failed {
		return exitError{1}
	}
	return nil
}

// session inspect: the windows and blocks.
func cmdSessionInspect(c *cli, args []string) error {
	fs := c.flags("[SESSION] [--json]")
	asJSON := fs.Bool("json", false, "the session's view, as JSON")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) > 1 {
		return usageError{"one session"}
	}
	conn, s, err := c.session(words, 0)
	if err != nil {
		return err
	}
	defer conn.Close()
	r, err := c.call(conn, "session.attach", object{"session_id": s.ID})
	if err != nil {
		return err
	}
	view := asObject(r["view"])
	clients := []object{}
	if cr, err := c.call(conn, "client.list", nil); err == nil {
		for _, cl := range list(cr, "clients") {
			ids, _ := cl["attached_session_ids"].([]any)
			for _, id := range ids {
				if id == s.ID && shownClient(cl, conn) {
					clients = append(clients, cl)
				}
			}
		}
	}
	if *asJSON {
		return c.printJSON(object{"session": object{"session_id": s.ID, "label": s.Label, "index": s.Index},
			"view": view, "clients": clients})
	}
	fmt.Fprintf(c.out, "%s  %s  (session %d)\n", s.ID, s.Label, s.Index)
	windows, blocks := viewBlocks(view)
	for i, w := range windows {
		active := ""
		if w["active"] == true {
			active = "  (active)"
		}
		fmt.Fprintf(c.out, "  window %d  %s  %s%s\n", i+1, shortID(str(w, "window_id")), str(w, "label"), active)
		for _, b := range blocks[str(w, "window_id")] {
			mark := ""
			if str(b, "block_id") == str(w, "focused_block_id") {
				mark = "  (focused)"
			}
			fmt.Fprintf(c.out, "    block  %s  %s%s\n", shortID(str(b, "block_id")), str(b, "label"), mark)
		}
	}
	for _, cl := range clients {
		info := asObject(cl["info"])
		name := str(info, "label")
		if name == "" {
			name = str(info, "name")
		}
		fmt.Fprintf(c.out, "  client %s  %s %s\n", shortID(str(cl, "client_id")), name, str(info, "platform"))
	}
	return nil
}

// session finds the session named by words[i] (or the default one), and
// leaves the connection open for what follows.
func (c *cli) session(words []string, i int) (*client.Conn, sessionRef, error) {
	conn, err := c.connect(false)
	if err != nil {
		return nil, sessionRef{}, err
	}
	sessions, err := listSessions(c, conn)
	if err != nil {
		conn.Close()
		return nil, sessionRef{}, err
	}
	ref := ""
	if i < len(words) {
		ref = words[i]
	}
	s, err := resolveSession(sessions, ref)
	if err != nil {
		conn.Close()
		return nil, sessionRef{}, err
	}
	return conn, s, nil
}

// session rename [SESSION] LABEL
func cmdSessionRename(c *cli, args []string) error {
	fs := c.flags("[SESSION] LABEL")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	var ref []string
	switch len(words) {
	case 1:
	case 2:
		ref = words[:1]
	default:
		return usageError{"rename [SESSION] LABEL"}
	}
	label := strings.TrimSpace(words[len(words)-1])
	if label == "" {
		return usageError{"the label is empty"}
	}
	conn, s, err := c.session(ref, 0)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := c.call(conn, "session.attach", object{"session_id": s.ID}); err != nil {
		return err
	}
	_, err = c.call(conn, "session.set_label", object{"session_id": s.ID, "label": label})
	return err
}

// session move [SESSION] (--before S | --after S | --index N)
func cmdSessionMove(c *cli, args []string) error {
	fs := c.flags("[SESSION] (--before S | --after S | --index N)")
	before := fs.String("before", "", "put it before this session")
	after := fs.String("after", "", "put it after this session")
	index := fs.Int("index", 0, "put it at this position (1 is first; past the end: last)")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	given := 0
	for _, set := range []bool{*before != "", *after != "", *index != 0} {
		if set {
			given++
		}
	}
	if given != 1 {
		return usageError{"one of --before, --after or --index"}
	}
	if *index < 0 {
		return usageError{"--index starts at 1"}
	}
	if len(words) > 1 {
		return usageError{"one session"}
	}
	conn, s, err := c.session(words, 0)
	if err != nil {
		return err
	}
	defer conn.Close()
	sessions, err := listSessions(c, conn)
	if err != nil {
		return err
	}
	// The others, in order: the session goes before one of them, or last.
	var others []sessionRef
	for _, o := range sessions {
		if o.ID != s.ID {
			others = append(others, o)
		}
	}
	at := len(others) // last
	switch {
	case *before != "" || *after != "":
		ref := *before + *after
		anchor, err := resolveSession(sessions, ref)
		if err != nil {
			return err
		}
		if anchor.ID == s.ID {
			return usageError{"a session can't move next to itself"}
		}
		for i, o := range others {
			if o.ID == anchor.ID {
				at = i
				if *after != "" {
					at++
				}
			}
		}
	default:
		at = min(*index-1, len(others))
	}
	payload := object{"session_id": s.ID}
	if at < len(others) {
		payload["before_session_id"] = others[at].ID
	}
	_, err = c.call(conn, "session.move", payload)
	return err
}
