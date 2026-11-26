package main

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/undefinedopcode/atlantis/internal/client"
)

// Finding sessions, windows, blocks and clients by what they are called:
// the server's rules (target.resolve; docs/protocol.md), so the command
// line and every other client agree. A whole id, then a label in any case,
// then a window's position, then 4-32 hex digits of an id (its start or
// end); ambiguous is an error that lists the candidates.
//
// Only if the server finds nothing does the command line try what it adds
// for people typing: a session's or block's position in its list, and a
// client's app name. A server without target.resolve gets those rules
// alone (resolveRef).

// lookup finds one of items: the server's answer for ref among them, in
// scope ({session, window}), else the command line's own.
func (c *cli) lookup(conn *client.Conn, kind string, items []sessionRef, ref string, scope object) (sessionRef, error) {
	if isBareUUID(ref) {
		ref = kind + ":" + ref
	}
	t, err := c.resolveTarget(conn, []string{kind}, ref, scope)
	switch code := client.Code(err); {
	case err == nil:
		id := str(t, kind+"_id")
		for _, it := range items {
			if it.ID == id {
				return it, nil
			}
		}
		return sessionRef{}, &client.Error{Code: kind + "_not_found", Message: fmt.Sprintf("no %s %q here", kind, ref)}
	case code == "method_not_found" || code == kind+"_not_found":
		return resolveRef(kind, items, ref)
	default:
		return sessionRef{}, err
	}
}

// resolveTarget asks target.resolve for one target of the kinds.
func (c *cli) resolveTarget(conn *client.Conn, kinds []string, ref string, scope object) (object, error) {
	payload := object{"kinds": kinds, "queries": []any{ref}}
	if scope != nil {
		payload["scope"] = scope
	}
	r, err := c.call(conn, "target.resolve", payload)
	if err != nil {
		return nil, err
	}
	results := list(r, "results")
	if len(results) != 1 {
		return nil, fmt.Errorf("target.resolve answered %d results", len(results))
	}
	res := results[0]
	switch str(res, "status") {
	case "resolved":
		return asObject(res["target"]), nil
	case "ambiguous":
		var what []string
		for _, cand := range list(res, "candidates") {
			what = append(what, describeTarget(cand))
		}
		return nil, fmt.Errorf("%q could be %s: give an id", ref, strings.Join(what, ", "))
	}
	return nil, &client.Error{Code: kinds[0] + "_not_found", Message: fmt.Sprintf("no %s %q", strings.Join(kinds, " or "), ref)}
}

// describeTarget: `window 3f2a1b2c "first" (window 2 of work)`.
func describeTarget(t object) string {
	kind := str(t, "kind")
	s := kind + " " + shortID(str(t, kind+"_id"))
	if l := str(t, "label"); l != "" {
		s += " " + strconv.Quote(l)
	}
	if w := str(t, "where"); w != "" {
		s += " (" + w + ")"
	}
	return s
}

// isBareUUID: an id without its "kind:".
func isBareUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if r != '-' {
				return false
			}
		} else if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

// findSession: a session by reference; empty, the default (resolveSession).
func (c *cli) findSession(conn *client.Conn, sessions []sessionRef, ref string) (sessionRef, error) {
	if ref == "" {
		return resolveSession(sessions, "")
	}
	return c.lookup(conn, "session", sessions, ref, nil)
}

func sessionScope(sessionID string) object { return object{"session": sessionID} }

func windowScope(sessionID, windowID string) object {
	return object{"session": sessionID, "window": windowID}
}
