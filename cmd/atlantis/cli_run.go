package main

import (
	"fmt"
	"strings"

	"github.com/undefinedopcode/atlantis/internal/client"
)

// run: a command in a new terminal, in a new window or (--split) beside a
// block; with --wait, its exit status is run's.
func cmdRun(c *cli, args []string) error { return runOrSplit(c, args, "") }

// split: the same, beside the block (right of it unless --split says).
func cmdSplit(c *cli, args []string) error { return runOrSplit(c, args, "right") }

var splitSides = map[string]struct{ direction, side string }{
	"right": {"horizontal", "after"}, "left": {"horizontal", "before"},
	"below": {"vertical", "after"}, "down": {"vertical", "after"},
	"above": {"vertical", "before"}, "up": {"vertical", "before"},
}

func runOrSplit(c *cli, args []string, defaultSplit string) error {
	usage := "[flags] -- COMMAND..."
	if defaultSplit != "" {
		usage = "[flags] [-- COMMAND...]"
	}
	fs := c.flags(usage)
	tf := addTargetFlags(fs, true, true)
	bf := addBlockFlags(fs)
	split := fs.String("split", defaultSplit, "beside the block: right, left, above or below (else a new window)")
	ratio := fs.Int("ratio", 50, "the new block's share of the space it splits, in percent")
	label := fs.String("label", "", "the block's label (and its window's, if new)")
	focus := fs.Bool("focus", true, "focus the new block (--focus=false: leave focus where it is)")
	wait := fs.Bool("wait", false, "wait for the program to end; its exit status is this command's")
	asJSON := fs.Bool("json", false, "as JSON")
	words, command, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) > 0 {
		return usageError{"the command goes after --: " + c.name + " -- " + strings.Join(words, " ")}
	}
	if defaultSplit == "" && len(command) == 0 {
		return usageError{"run what? (run -- COMMAND...)"}
	}
	if *ratio < 1 || *ratio > 99 {
		return usageError{"--ratio is 1 to 99"}
	}
	side, ok := splitSides[*split]
	if *split != "" && !ok {
		return usageError{"--split is right, left, above or below"}
	}
	block, err := bf.block(c, command)
	if err != nil {
		return err
	}
	if *label != "" {
		block["label"] = *label
	}
	if *wait {
		c.wantEvents = true
	}
	t, err := c.target(tf, "", *split != "")
	if err != nil {
		return err
	}
	defer t.conn.Close()
	var r object
	if *split == "" {
		payload := object{"session_id": t.session.ID, "layout": object{"block": block}, "focus": *focus}
		if *label != "" {
			payload["window_label"] = *label
		}
		r, err = c.call(t.conn, "session.new_window", payload)
	} else {
		share := float64(*ratio) / 100 // the first pane's share is the split's ratio
		if side.side == "after" {
			share = 1 - share
		}
		r, err = c.call(t.conn, "session.new_split", object{"session_id": t.session.ID,
			"anchor_block_id": str(t.block, "block_id"), "direction": side.direction, "side": side.side,
			"ratio": share, "layout": object{"block": block}, "focus": *focus})
	}
	if err != nil {
		return err
	}
	ids, _ := r["block_ids"].([]any)
	if len(ids) == 0 {
		return fmt.Errorf("the server made no block")
	}
	id := fmt.Sprint(ids[0])
	out := object{"session_id": t.session.ID, "block_id": id}
	if w := str(r, "window_id"); w != "" {
		out["window_id"] = w
	}
	if !*asJSON {
		fmt.Fprintln(c.out, shortID(id))
	}
	if !*wait {
		if *asJSON {
			return c.printJSON(out)
		}
		return nil
	}
	code, err := waitForExit(c, t.conn, t.session.ID, id)
	if err != nil {
		return err
	}
	if *asJSON {
		out["exit_code"] = code
		c.printJSON(out)
	}
	if code != 0 {
		return exitError{code}
	}
	return nil
}

// waitForExit: a block's program's exit status, once it ends (1 if the
// block or its session goes first).
func waitForExit(c *cli, conn *client.Conn, sessionID, blockID string) (int, error) {
	for {
		select {
		case <-c.ctx.Done():
			return 0, c.ctx.Err()
		case m, ok := <-conn.Events():
			if !ok {
				return 0, fmt.Errorf("the server went away: %v", conn.Err())
			}
			p := asObject(m["payload"])
			payload := asObject(p["payload"])
			switch str(p, "type") {
			case "session_destroyed":
				if str(payload, "session_id") == sessionID {
					return 1, nil
				}
			case "session_event":
				if str(payload, "session_id") != sessionID {
					continue
				}
				ev := asObject(payload["event"])
				evp := asObject(ev["payload"])
				switch {
				case str(ev, "type") == "block_event" && str(evp, "block_id") == blockID && str(evp, "name") == "child_exited":
					code, _ := asObject(evp["payload"])["exit_code"].(float64)
					return exitStatus(int(code)), nil
				case str(ev, "type") == "block_closed" && str(evp, "block_id") == blockID:
					return 1, nil
				}
			}
		}
	}
}

// block ls: a session's blocks (or a window's, or every session's).
func cmdBlockLs(c *cli, args []string) error {
	fs := c.flags("[-s SESSION] [-w WINDOW | -A] [--json] [-q] [--short=false]")
	tf := addTargetFlags(fs, true, false)
	all := fs.Bool("A", false, "every session's blocks")
	fs.BoolVar(all, "all", false, "every session's blocks")
	asJSON := fs.Bool("json", false, "as JSON")
	quiet := fs.Bool("q", false, "ids only")
	short := fs.Bool("short", true, "short ids")
	if words, _, err := parse(fs, args); err != nil {
		return err
	} else if len(words) > 0 {
		return usageError{"block ls takes no arguments"}
	}
	type scope struct {
		session sessionRef
		window  object
	}
	var scopes []scope
	var conn *client.Conn
	if *all {
		var err error
		if conn, err = c.connect(false); err != nil {
			return err
		}
		sessions, err := listSessions(c, conn)
		if err != nil {
			conn.Close()
			return err
		}
		for _, s := range sessions {
			scopes = append(scopes, scope{session: s})
		}
	} else {
		t, err := c.target(tf, "", false)
		if err != nil {
			return err
		}
		conn = t.conn
		sc := scope{session: t.session}
		if deref(tf.window) != "" {
			sc.window = t.window
		}
		scopes = append(scopes, sc)
	}
	defer conn.Close()
	here := c.env("REX_BLOCK")
	rows := []object{}
	for _, sc := range scopes {
		r, err := c.call(conn, "session.attach", object{"session_id": sc.session.ID})
		if err != nil {
			return err
		}
		view := asObject(r["view"])
		for _, w := range list(view, "windows") {
			if sc.window != nil && str(w, "window_id") != str(sc.window, "window_id") {
				continue
			}
			for _, b := range blockRefs(view, w) {
				rows = append(rows, object{"session_id": sc.session.ID, "session_label": sc.session.Label,
					"window_id": str(w, "window_id"), "window_label": str(w, "label"), "block_id": b.ID, "label": b.Label,
					"focused": str(w, "focused_block_id") == b.ID, "active_window": w["active"] == true, "here": b.ID == here})
			}
		}
	}
	if *asJSON {
		return c.printJSON(object{"blocks": rows})
	}
	if *quiet {
		for _, r := range rows {
			fmt.Fprintln(c.out, idText(str(r, "block_id"), *short))
		}
		return nil
	}
	tw := c.table()
	if *all {
		fmt.Fprint(tw, "SESSION\t")
	}
	fmt.Fprintln(tw, "ID\tLABEL\tWINDOW\t")
	for _, r := range rows {
		if *all {
			fmt.Fprintf(tw, "%s\t", str(r, "session_label"))
		}
		var marks []string
		if r["here"] == true {
			marks = append(marks, "(here)")
		}
		if r["focused"] == true && r["active_window"] == true {
			marks = append(marks, "(focused)")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", idText(str(r, "block_id"), *short), str(r, "label"), str(r, "window_label"),
			strings.Join(marks, " "))
	}
	return tw.Flush()
}

// block close BLOCK...: close terminals (their programs end); a window
// left empty closes, and a session left empty ends.
func cmdBlockClose(c *cli, args []string) error {
	fs := c.flags("BLOCK... [-s SESSION]")
	tf := addTargetFlags(fs, false, false)
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) == 0 {
		return usageError{"which blocks? (atlantis block ls)"}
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
	if ref := deref(tf.session); ref != "" {
		s, err := c.findSession(conn, sessions, ref)
		if err != nil {
			return err
		}
		sessions = []sessionRef{s}
	}
	views := map[string]object{}
	for _, s := range sessions {
		if r, err := c.call(conn, "session.attach", object{"session_id": s.ID}); err == nil {
			views[s.ID] = asObject(r["view"])
		}
	}
	type target struct{ session, block string }
	var targets []target
	for _, w := range words {
		var found []target
		for _, s := range sessions {
			if b, err := c.lookup(conn, "block", blockRefs(views[s.ID], nil), w, sessionScope(s.ID)); err == nil {
				found = append(found, target{s.ID, b.ID})
			}
		}
		switch len(found) {
		case 0:
			return &client.Error{Code: "block_not_found", Message: fmt.Sprintf("no block %q", w)}
		case 1:
			targets = append(targets, found[0])
		default:
			return fmt.Errorf("%q could be blocks in %d sessions: give an id, or -s", w, len(found))
		}
	}
	for _, t := range targets {
		if _, err := c.call(conn, "block.close", object{"session_id": t.session, "block_id": t.block}); err != nil &&
			client.Code(err) != "session_not_found" {
			return err
		}
	}
	return nil
}
