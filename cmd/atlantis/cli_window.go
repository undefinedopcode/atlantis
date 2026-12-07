package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/undefinedopcode/atlantis/pkg/client"
)

// target is what a command acts on: a session, a window in it, a block.
type target struct {
	conn    *client.Conn
	session sessionRef
	view    object
	window  object // nil if the session has none
	block   object // nil unless asked for
}

// targetFlags adds -s, -w (and -b if blocks) to a command's flags.
type targetFlags struct{ session, window, block *string }

func addTargetFlags(fs *flag.FlagSet, window, block bool) targetFlags {
	var t targetFlags
	t.session = fs.String("s", "", "the session (default: this one, or the only one)")
	fs.StringVar(t.session, "session", "", "the session")
	if window {
		t.window = fs.String("w", "", "the window (default: this one, or the active one)")
		fs.StringVar(t.window, "window", "", "the window")
	}
	if block {
		t.block = fs.String("b", "", "the block (default: this one, or the focused one)")
		fs.StringVar(t.block, "block", "", "the block")
	}
	return t
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// target connects and finds the session, window (and block, if wantBlock)
// the flags name; left out, where this runs ($REX_SESSION, $REX_BLOCK), or
// the session's active window and its focused block. A block named without
// a session is looked for in every session.
func (c *cli) target(tf targetFlags, windowRef string, wantBlock bool) (*target, error) {
	conn, err := c.connect(false)
	if err != nil {
		return nil, err
	}
	t := &target{conn: conn}
	fail := func(err error) (*target, error) {
		conn.Close()
		return nil, err
	}
	sessions, err := listSessions(c, conn)
	if err != nil {
		return fail(err)
	}
	blockRef := deref(tf.block)
	if deref(tf.session) == "" && blockRef != "" {
		// A block anywhere: the server looks in every session.
		if bt, err := c.resolveTarget(conn, []string{"block"}, blockRef, nil); err == nil {
			for _, s := range sessions {
				if s.ID == str(bt, "session_id") {
					if r, err := c.call(conn, "session.attach", object{"session_id": s.ID}); err == nil {
						t.session, t.view = s, asObject(r["view"])
					}
				}
			}
		} else if code := client.Code(err); code != "block_not_found" && code != "method_not_found" {
			return fail(err)
		}
		// Else the command line's own: the first session that has it.
		for _, s := range sessions {
			if t.view != nil {
				break
			}
			r, err := c.call(conn, "session.attach", object{"session_id": s.ID})
			if err != nil {
				continue
			}
			if _, err := resolveRef("block", blockRefs(asObject(r["view"]), nil), blockRef); err == nil {
				t.session, t.view = s, asObject(r["view"])
				break
			}
		}
		if t.view == nil {
			return fail(&client.Error{Code: "block_not_found", Message: fmt.Sprintf("no block %q in any session", blockRef)})
		}
	} else {
		if t.session, err = c.findSession(conn, sessions, deref(tf.session)); err != nil {
			return fail(err)
		}
		r, err := c.call(conn, "session.attach", object{"session_id": t.session.ID})
		if err != nil {
			return fail(err)
		}
		t.view = asObject(r["view"])
	}
	windows := list(t.view, "windows")
	here := os.Getenv("REX_BLOCK")
	if windowRef == "" {
		windowRef = deref(tf.window)
	}
	switch {
	case windowRef != "":
		w, err := c.lookup(conn, "window", windowRefs(windows), windowRef, sessionScope(t.session.ID))
		if err != nil {
			return fail(err)
		}
		t.window = windows[w.Index-1]
	case blockRef != "":
		// The block's window, found below.
	default:
		t.window = windowOf(t.view, here)
		if t.window == nil {
			for _, w := range windows {
				if windowActive(t.view, w) {
					t.window = w
				}
			}
		}
		if t.window == nil && len(windows) > 0 {
			t.window = windows[0]
		}
	}
	if !wantBlock {
		return t, nil
	}
	switch {
	case blockRef != "":
		scope := sessionScope(t.session.ID)
		if t.window != nil {
			scope = windowScope(t.session.ID, str(t.window, "window_id"))
		}
		b, err := c.lookup(conn, "block", blockRefs(t.view, t.window), blockRef, scope)
		if err != nil {
			return fail(err)
		}
		t.block = blockByID(t.view, b.ID)
		if t.window == nil {
			t.window = windowOf(t.view, b.ID)
		}
	case here != "" && windowOf(t.view, here) != nil && (t.window == nil || str(windowOf(t.view, here), "window_id") == str(t.window, "window_id")):
		t.block = blockByID(t.view, here)
	case t.window != nil:
		focused := str(t.window, "focused_block_id")
		if focused == "" {
			if refs := blockRefs(t.view, t.window); len(refs) > 0 {
				focused = refs[0].ID
			}
		}
		t.block = blockByID(t.view, focused)
	}
	if t.block == nil {
		return fail(errors.New("no block there"))
	}
	return t, nil
}

func windowRefs(windows []object) []sessionRef {
	out := make([]sessionRef, len(windows))
	for i, w := range windows {
		out[i] = sessionRef{ID: str(w, "window_id"), Label: str(w, "label"), Index: i + 1}
	}
	return out
}

// blockRefs: the blocks of one window (or all), in layout order.
func blockRefs(view, window object) []sessionRef {
	var out []sessionRef
	for _, w := range list(view, "windows") {
		if window != nil && str(w, "window_id") != str(window, "window_id") {
			continue
		}
		for _, l := range list(w, "layers") {
			for _, b := range list(l, "blocks") {
				out = append(out, sessionRef{ID: str(b, "block_id"), Label: str(b, "label"), Index: len(out) + 1})
			}
		}
	}
	return out
}

func blockByID(view object, id string) object {
	for _, w := range list(view, "windows") {
		for _, l := range list(w, "layers") {
			for _, b := range list(l, "blocks") {
				if str(b, "block_id") == id {
					b["window_id"] = str(w, "window_id")
					return b
				}
			}
		}
	}
	return nil
}

func windowOf(view object, blockID string) object {
	if blockID == "" {
		return nil
	}
	for _, w := range list(view, "windows") {
		for _, l := range list(w, "layers") {
			for _, b := range list(l, "blocks") {
				if str(b, "block_id") == blockID {
					return w
				}
			}
		}
	}
	return nil
}

// ---- Windows. ---------------------------------------------------------------

func cmdWindowLs(c *cli, args []string) error {
	fs := c.flags("[-s SESSION | -A] [--json] [-q] [--short=false]")
	tf := addTargetFlags(fs, false, false)
	all := fs.Bool("A", false, "every session's windows")
	fs.BoolVar(all, "all", false, "every session's windows")
	asJSON := fs.Bool("json", false, "as JSON")
	quiet := fs.Bool("q", false, "ids only")
	short := fs.Bool("short", true, "short ids")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) > 0 {
		return usageError{"window ls takes no arguments"}
	}
	var sessions []sessionRef
	var conn *client.Conn
	if *all {
		if conn, err = c.connect(false); err != nil {
			return err
		}
		if sessions, err = listSessions(c, conn); err != nil {
			conn.Close()
			return err
		}
	} else {
		t, err := c.target(tf, "", false)
		if err != nil {
			return err
		}
		conn, sessions = t.conn, []sessionRef{t.session}
	}
	defer conn.Close()
	rows := []object{}
	for _, s := range sessions {
		r, err := c.call(conn, "session.attach", object{"session_id": s.ID})
		if err != nil {
			return err
		}
		view := asObject(r["view"])
		for i, w := range list(view, "windows") {
			rows = append(rows, object{"session_id": s.ID, "session_label": s.Label, "window_id": str(w, "window_id"),
				"label": str(w, "label"), "index": i + 1, "blocks": len(blockRefs(view, w)), "active": windowActive(view, w)})
		}
	}
	if *asJSON {
		return c.printJSON(object{"windows": rows})
	}
	if *quiet {
		for _, r := range rows {
			fmt.Fprintln(c.out, idText(str(r, "window_id"), *short))
		}
		return nil
	}
	tw := c.table()
	if *all {
		fmt.Fprint(tw, "SESSION\t")
	}
	fmt.Fprintln(tw, "#\tID\tLABEL\tBLOCKS\t")
	for _, r := range rows {
		if *all {
			fmt.Fprintf(tw, "%s\t", str(r, "session_label"))
		}
		mark := ""
		if r["active"] == true {
			mark = "(active)"
		}
		fmt.Fprintf(tw, "%v\t%s\t%s\t%v\t%s\n", r["index"], idText(str(r, "window_id"), *short), str(r, "label"), r["blocks"], mark)
	}
	return tw.Flush()
}

func cmdWindowNew(c *cli, args []string) error {
	fs := c.flags("[-s SESSION] [LABEL] [flags] [-- COMMAND...]")
	tf := addTargetFlags(fs, false, false)
	bf := addBlockFlags(fs)
	focus := fs.Bool("focus", true, "make it the active window")
	asJSON := fs.Bool("json", false, "as JSON")
	words, command, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) > 1 {
		return usageError{"one label (quote it if it has spaces), then -- COMMAND"}
	}
	block, err := bf.block(c, command)
	if err != nil {
		return err
	}
	t, err := c.target(tf, "", false)
	if err != nil {
		return err
	}
	defer t.conn.Close()
	payload := object{"session_id": t.session.ID, "layout": object{"block": block}, "focus": *focus}
	if len(words) == 1 {
		payload["window_label"] = words[0]
	}
	r, err := c.call(t.conn, "session.new_window", payload)
	if err != nil {
		return err
	}
	if *asJSON {
		return c.printJSON(r)
	}
	fmt.Fprintln(c.out, shortID(str(r, "window_id")))
	return nil
}

// blockFlags: how a new block runs (new, window new, ...).
type blockFlags struct {
	cwd, shell *string
	keepOpen   *bool
	env        *stringList
}

func addBlockFlags(fs *flag.FlagSet) blockFlags {
	var b blockFlags
	b.cwd = fs.String("cwd", "", "the directory to start in (default: here, if the server is; else home)")
	fs.StringVar(b.cwd, "c", "", "the directory to start in")
	b.keepOpen = fs.Bool("keep-open", false, "keep the block when its program ends")
	b.shell = fs.String("shell", "", "the shell (none: run COMMAND itself, not with the shell)")
	b.env = &stringList{}
	fs.Var(b.env, "env", "set `NAME=VALUE`, or copy NAME from here (repeatable; saved with the terminal, not for secrets)")
	return b
}

// block: the layout leaf for a terminal running COMMAND (or a shell).
func (b blockFlags) block(c *cli, command []string) (object, error) {
	opts := object{}
	if *b.cwd != "" {
		abs, err := absDir(*b.cwd, serverIsLocal(c.server))
		if err != nil {
			return nil, err
		}
		opts["cwd"] = abs
	} else if serverIsLocal(c.server) {
		if wd, err := os.Getwd(); err == nil {
			opts["cwd"] = wd
		}
	}
	if *b.shell != "" {
		opts["shell"] = *b.shell
	}
	switch {
	case len(command) > 0 && *b.shell == "none":
		opts["command"] = toAny(command)
	case len(command) > 0:
		opts["command"] = shellJoin(command)
	case *b.shell == "none":
		return nil, usageError{"--shell none needs a COMMAND"}
	}
	if *b.keepOpen {
		opts["exit"] = object{"on_completion": false}
	}
	if len(*b.env) > 0 {
		env, err := envOption(*b.env, os.LookupEnv)
		if err != nil {
			return nil, err
		}
		opts["env"] = env
	}
	return object{"flavor": shellFlavor, "options": opts}, nil
}

// envOption: --env's, as the terminal's env option: NAME=VALUE sets it,
// NAME copies it from here, and takes it out where it isn't set here.
func envOption(specs []string, lookup func(string) (string, bool)) (object, error) {
	env := object{}
	for _, spec := range specs {
		name, val, set := strings.Cut(spec, "=")
		if name == "" {
			return nil, fmt.Errorf("--env: environment variable %q has no name", spec)
		}
		if !set {
			if v, ok := lookup(name); ok {
				val, set = v, true
			}
		}
		if set {
			env[name] = val
		} else {
			env[name] = nil
		}
	}
	return env, nil
}

func cmdWindowInspect(c *cli, args []string) error {
	fs := c.flags("[WINDOW] [-s SESSION] [--json]")
	tf := addTargetFlags(fs, false, false)
	asJSON := fs.Bool("json", false, "as JSON")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) > 1 {
		return usageError{"one window"}
	}
	t, err := c.target(tf, first(words), false)
	if err != nil {
		return err
	}
	defer t.conn.Close()
	if t.window == nil {
		return errors.New("the session has no windows")
	}
	if *asJSON {
		return c.printJSON(object{"session_id": t.session.ID, "window": t.window})
	}
	w := t.window
	active := ""
	if windowActive(t.view, w) {
		active = "  (active)"
	}
	fmt.Fprintf(c.out, "%s  %s  in %s%s\n", str(w, "window_id"), str(w, "label"), t.session.Label, active)
	for _, l := range list(w, "layers") {
		if str(l, "kind") != "" && str(l, "kind") != "tiled" {
			fmt.Fprintf(c.out, "  %s layer %s\n", str(l, "kind"), shortID(str(l, "layer_id")))
		}
		for _, b := range list(l, "blocks") {
			mark := ""
			if str(b, "block_id") == str(w, "focused_block_id") {
				mark += "  (focused)"
			}
			if str(b, "block_id") == str(w, "zoomed_block_id") {
				mark += "  (zoomed)"
			}
			fmt.Fprintf(c.out, "    block  %s  %s%s\n", shortID(str(b, "block_id")), str(b, "label"), mark)
		}
	}
	return nil
}

func first(words []string) string {
	if len(words) == 0 {
		return ""
	}
	return words[0]
}

func cmdWindowFocus(c *cli, args []string) error {
	fs := c.flags("[WINDOW | next | prev] [-s SESSION] [--wrap=false]")
	tf := addTargetFlags(fs, false, false)
	wrap := fs.Bool("wrap", true, "next and prev wrap around")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) != 1 {
		return usageError{"which window? (an id, label or position; next; prev)"}
	}
	switch words[0] {
	case "next", "prev", "previous":
		t, err := c.target(tf, "", false)
		if err != nil {
			return err
		}
		defer t.conn.Close()
		method := "session.focus_next_window"
		if words[0] != "next" {
			method = "session.focus_previous_window"
		}
		_, err = c.call(t.conn, method, object{"session_id": t.session.ID, "wrap": *wrap})
		return err
	}
	t, err := c.target(tf, words[0], false)
	if err != nil {
		return err
	}
	defer t.conn.Close()
	_, err = c.call(t.conn, "session.focus_window", object{"session_id": t.session.ID, "window_id": str(t.window, "window_id")})
	return err
}

func cmdWindowRename(c *cli, args []string) error {
	fs := c.flags("[WINDOW] LABEL [-s SESSION]")
	tf := addTargetFlags(fs, false, false)
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) < 1 || len(words) > 2 {
		return usageError{"rename [WINDOW] LABEL"}
	}
	label := strings.TrimSpace(words[len(words)-1])
	if label == "" {
		return usageError{"the label is empty"}
	}
	t, err := c.target(tf, first(words[:len(words)-1]), false)
	if err != nil {
		return err
	}
	defer t.conn.Close()
	if t.window == nil {
		return errors.New("the session has no windows")
	}
	_, err = c.call(t.conn, "session.set_window_label", object{"session_id": t.session.ID,
		"window_id": str(t.window, "window_id"), "label": label})
	return err
}

func cmdWindowClose(c *cli, args []string) error {
	fs := c.flags("WINDOW... [-s SESSION]")
	tf := addTargetFlags(fs, false, false)
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) == 0 {
		return usageError{"which windows? (atlantis window ls)"}
	}
	t, err := c.target(tf, "", false)
	if err != nil {
		return err
	}
	defer t.conn.Close()
	windows := list(t.view, "windows")
	var ids []string
	for _, w := range words {
		ref, err := c.lookup(t.conn, "window", windowRefs(windows), w, sessionScope(t.session.ID))
		if err != nil {
			return err
		}
		ids = append(ids, ref.ID)
	}
	for _, id := range ids {
		if _, err := c.call(t.conn, "session.close_window", object{"session_id": t.session.ID, "window_id": id}); err != nil {
			if client.Code(err) == "session_not_found" { // the last window: the session went with it
				return nil
			}
			return err
		}
	}
	return nil
}

func cmdWindowMove(c *cli, args []string) error {
	fs := c.flags("[WINDOW] (--before W | --after W | --index N) [-s SESSION]")
	tf := addTargetFlags(fs, false, false)
	before := fs.String("before", "", "put it before this window")
	after := fs.String("after", "", "put it after this window")
	index := fs.Int("index", 0, "put it at this position (1 is first; past the end: last)")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if n := countSet(*before != "", *after != "", *index != 0); n != 1 {
		return usageError{"one of --before, --after or --index"}
	}
	if *index < 0 {
		return usageError{"--index starts at 1"}
	}
	if len(words) > 1 {
		return usageError{"one window"}
	}
	t, err := c.target(tf, first(words), false)
	if err != nil {
		return err
	}
	defer t.conn.Close()
	if t.window == nil {
		return errors.New("the session has no windows")
	}
	refs := windowRefs(list(t.view, "windows"))
	id := str(t.window, "window_id")
	beforeID, err := placeBefore(refs, id, *before, *after, *index, "window", func(ref string) (sessionRef, error) {
		return c.lookup(t.conn, "window", refs, ref, sessionScope(t.session.ID))
	})
	if err != nil {
		return err
	}
	payload := object{"session_id": t.session.ID, "window_id": id}
	if beforeID != "" {
		payload["before_window_id"] = beforeID
	}
	_, err = c.call(t.conn, "session.move_window", payload)
	return err
}

func countSet(set ...bool) int {
	n := 0
	for _, s := range set {
		if s {
			n++
		}
	}
	return n
}

// placeBefore: for moving item id to --before/--after/--index among items,
// the id it goes before ("" for last).
func placeBefore(items []sessionRef, id, before, after string, index int, kind string,
	find func(ref string) (sessionRef, error)) (string, error) {
	var others []sessionRef
	for _, o := range items {
		if o.ID != id {
			others = append(others, o)
		}
	}
	at := len(others)
	if before != "" || after != "" {
		anchor, err := find(before + after)
		if err != nil {
			return "", err
		}
		if anchor.ID == id {
			return "", usageError{fmt.Sprintf("a %s can't move next to itself", kind)}
		}
		for i, o := range others {
			if o.ID == anchor.ID {
				at = i
				if after != "" {
					at++
				}
			}
		}
	} else {
		at = min(index-1, len(others))
	}
	if at < len(others) {
		return others[at].ID, nil
	}
	return "", nil
}

// windowActive: whether a view's window is its active one (Rex gives the
// view's active_window_id; atlantis also marks the window).
func windowActive(view, w object) bool {
	if id := str(view, "active_window_id"); id != "" {
		return str(w, "window_id") == id
	}
	return w["active"] == true
}
