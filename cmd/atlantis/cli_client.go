package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/internal/client"
)

// clientName: a client's label, else its app's name.
func clientName(cl object) string {
	info := asObject(cl["info"])
	if l := str(info, "label"); l != "" {
		return l
	}
	return str(info, "name")
}

func listClients(c *cli, conn *client.Conn) ([]object, error) {
	r, err := c.call(conn, "client.list", nil)
	if err != nil {
		return nil, err
	}
	return list(r, "clients"), nil
}

// findClient: a client by the server's rules (target.resolve: id, label,
// part of an id), else by the command line's: its label or app name, among
// the clients connected (this command line aside).
func (c *cli) findClient(conn *client.Conn, clients []object, ref string) (object, error) {
	if isBareUUID(ref) {
		ref = "client:" + ref
	}
	t, err := c.resolveTarget(conn, []string{"client"}, ref, nil)
	switch code := client.Code(err); {
	case err == nil:
		for _, cl := range clients {
			if str(cl, "client_id") == str(t, "client_id") {
				return cl, nil
			}
		}
	case code != "client_not_found" && code != "method_not_found":
		return nil, err
	}
	return findClient(clients, conn.ClientID(), ref)
}

// findClient: the command line's own rules.
func findClient(clients []object, self, ref string) (object, error) {
	var refs []sessionRef
	var shown []object
	for _, cl := range clients {
		if str(cl, "client_id") == self {
			continue
		}
		shown = append(shown, cl)
		refs = append(refs, sessionRef{ID: str(cl, "client_id"), Label: clientName(cl), Index: len(refs) + 1})
	}
	r, err := resolveRef("client", refs, ref)
	if err != nil {
		return nil, err
	}
	return shown[r.Index-1], nil
}

// client ls: who is connected.
func cmdClientLs(c *cli, args []string) error {
	fs := c.flags("[--all] [--json] [-q] [--short=false]")
	all := fs.Bool("all", false, "command lines too, and clients lost (they may come back)")
	fs.BoolVar(all, "A", false, "command lines too")
	asJSON := fs.Bool("json", false, "as JSON")
	quiet := fs.Bool("q", false, "ids only")
	short := fs.Bool("short", true, "short ids")
	if words, _, err := parse(fs, args); err != nil {
		return err
	} else if len(words) > 0 {
		return usageError{"client ls takes no arguments"}
	}
	conn, err := c.connect(false)
	if err != nil {
		return err
	}
	defer conn.Close()
	clients, err := listClients(c, conn)
	if err != nil {
		return err
	}
	var rows []object
	for _, cl := range clients {
		if *all || shownClient(cl, conn) {
			rows = append(rows, cl)
		}
	}
	if *asJSON {
		if rows == nil {
			rows = []object{}
		}
		return c.printJSON(object{"clients": rows})
	}
	if *quiet {
		for _, r := range rows {
			fmt.Fprintln(c.out, idText(str(r, "client_id"), *short))
		}
		return nil
	}
	if len(rows) == 0 {
		fmt.Fprintln(c.err, "no clients")
		return nil
	}
	tw := c.table()
	fmt.Fprintln(tw, "ID\tNAME\tKIND\tPLATFORM\tSTATE\tSESSIONS\tACTIONS\t")
	for _, r := range rows {
		info := asObject(r["info"])
		ids, _ := r["attached_session_ids"].([]any)
		actions, _ := r["actions"].([]any)
		self := ""
		if str(r, "client_id") == conn.ClientID() {
			self = "(this)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\n", idText(str(r, "client_id"), *short), clientName(r),
			str(info, "kind"), str(info, "platform"), str(r, "connection_state"), len(ids), len(actions), self)
	}
	return tw.Flush()
}

// client inspect [CLIENT]: one client, its sessions and actions.
func cmdClientInspect(c *cli, args []string) error {
	fs := c.flags("[CLIENT] [--json]")
	asJSON := fs.Bool("json", false, "as JSON")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) > 1 {
		return usageError{"one client"}
	}
	ref := first(words)
	if ref == "" {
		ref = c.clientRef
	}
	if ref == "" {
		return usageError{"which client? (atlantis client ls)"}
	}
	conn, err := c.connect(false)
	if err != nil {
		return err
	}
	defer conn.Close()
	clients, err := listClients(c, conn)
	if err != nil {
		return err
	}
	cl, err := c.findClient(conn, clients, ref)
	if err != nil {
		return err
	}
	// client.inspect adds who it is and when it came (older servers: not).
	full, _ := c.call(conn, "client.inspect", object{"client_id": str(cl, "client_id")})
	if *asJSON {
		if full != nil {
			return c.printJSON(full)
		}
		return c.printJSON(cl)
	}
	info := asObject(cl["info"])
	fmt.Fprintf(c.out, "%s  %s  (%s %s %s, %s)\n", str(cl, "client_id"), clientName(cl), str(info, "name"),
		str(info, "version"), str(info, "platform"), str(cl, "connection_state"))
	if full != nil {
		fc := asObject(full["client"])
		pr := asObject(fc["principal"])
		line := fmt.Sprintf("  who      %s (%s)", str(pr, "display"), str(pr, "transport"))
		if t, err := time.Parse(time.RFC3339Nano, str(fc, "connected_at")); err == nil {
			line += ", connected " + t.Local().Format("2006-01-02 15:04:05")
		}
		if t, err := time.Parse(time.RFC3339Nano, str(fc, "connection_lost_at")); err == nil {
			line += ", lost " + t.Local().Format("15:04:05")
		}
		fmt.Fprintln(c.out, line)
	}
	sessions, _ := listSessions(c, conn)
	labels := map[string]string{}
	for _, s := range sessions {
		labels[s.ID] = s.Label
	}
	ids, _ := cl["attached_session_ids"].([]any)
	for _, id := range ids {
		fmt.Fprintf(c.out, "  session  %s  %s\n", shortID(fmt.Sprint(id)), labels[fmt.Sprint(id)])
	}
	actions, declared := cl["actions"].([]any)
	if !declared {
		fmt.Fprintln(c.out, "  (no actions declared)")
	}
	printActions(c, actions, nil, "  ")
	return nil
}

// actions: the server's (its configuration's and blocks'), or with -C a
// client's.
func cmdActions(c *cli, args []string) error {
	fs := c.flags("[-C CLIENT] [--json]")
	asJSON := fs.Bool("json", false, "as JSON")
	if words, _, err := parse(fs, args); err != nil {
		return err
	} else if len(words) > 0 {
		return usageError{"actions takes no arguments"}
	}
	conn, err := c.connect(false)
	if err != nil {
		return err
	}
	defer conn.Close()
	var actions []any
	var keymap object
	if c.clientRef != "" {
		clients, err := listClients(c, conn)
		if err != nil {
			return err
		}
		cl, err := c.findClient(conn, clients, c.clientRef)
		if err != nil {
			return err
		}
		actions, _ = cl["actions"].([]any)
	} else {
		if keymap, err = c.call(conn, "client.keymap", object{"server_actions": "all"}); err != nil {
			return err
		}
		actions, _ = keymap["actions"].([]any)
	}
	if actions == nil {
		actions = []any{}
	}
	if *asJSON {
		return c.printJSON(object{"actions": actions})
	}
	if len(actions) == 0 {
		fmt.Fprintln(c.err, "no actions")
		return nil
	}
	printActions(c, actions, keymap, "")
	return nil
}

// printActions: NAME KIND TITLE KEYS (from a keymap, if given).
func printActions(c *cli, actions []any, keymap object, indent string) {
	if len(actions) == 0 {
		return
	}
	keys := map[string]string{}
	for _, b := range list(keymap, "bindings") {
		a := str(b, "action")
		if _, seen := keys[a]; seen || str(b, "mode") != "" {
			continue
		}
		keys[a] = keysText(b)
	}
	tw := c.table()
	fmt.Fprintf(tw, "%sNAME\tKIND\tTITLE\tKEYS\t\n", indent)
	for _, raw := range actions {
		a := asObject(raw)
		fmt.Fprintf(tw, "%s%s\t%s\t%s\t%s\t\n", indent, str(a, "name"), str(a, "kind"), str(a, "title"), keys[str(a, "name")])
	}
	tw.Flush()
}

func keysText(b object) string {
	raw, _ := b["keys"].([]any)
	parts := make([]string, len(raw))
	for i, k := range raw {
		parts[i] = fmt.Sprint(k)
	}
	return strings.Join(parts, " ")
}

// keymap: the bindings a client gets; with --request, the client.keymap
// request a client sends (its actions and default bindings).
func cmdKeymap(c *cli, args []string) error {
	fs := c.flags("[--request FILE|-] [--json]")
	request := fs.String("request", "", "a client.keymap request, as JSON (- for standard input)")
	asJSON := fs.Bool("json", false, "the whole answer, as JSON")
	if words, _, err := parse(fs, args); err != nil {
		return err
	} else if len(words) > 0 {
		return usageError{"keymap takes no arguments"}
	}
	payload := object{}
	if *request != "" {
		var data []byte
		var err error
		if *request == "-" {
			data, err = io.ReadAll(c.stdin())
		} else {
			data, err = os.ReadFile(*request)
		}
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &payload); err != nil {
			return fmt.Errorf("%s: %w", *request, err)
		}
	}
	conn, err := c.connect(false)
	if err != nil {
		return err
	}
	defer conn.Close()
	r, err := c.call(conn, "client.keymap", payload)
	if err != nil {
		return err
	}
	if *asJSON {
		return c.printJSON(r)
	}
	tw := c.table()
	fmt.Fprintln(tw, "KEYS\tMODE\tACTION\tARGS\tSOURCE\t")
	for _, b := range list(r, "bindings") {
		args := ""
		if a := asObject(b["args"]); len(a) > 0 {
			data, _ := json.Marshal(a)
			args = string(data)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t\n", keysText(b), str(b, "mode"), str(b, "action"), args, str(b, "source"))
	}
	tw.Flush()
	for _, m := range list(r, "modes") {
		ex := ""
		if m["exclusive"] == true {
			ex = " (exclusive)"
		}
		fmt.Fprintf(c.out, "mode %s%s\n", str(m, "name"), ex)
	}
	cfg := asObject(r["config"])
	fmt.Fprintf(c.out, "config %s (generation %s)\n", str(cfg, "path"), num(cfg["generation"]))
	if printDiagnostics(c, nonNil(asSlice(r["diagnostics"]))) > 0 {
		return exitError{1}
	}
	return nil
}

func asSlice(v any) []any { s, _ := v.([]any); return s }
