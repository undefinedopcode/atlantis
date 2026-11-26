package server

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/undefinedopcode/atlantis/internal/model"
)

// target.resolve and target.complete: sessions, windows, blocks and clients
// by what people call them, as tuxosaurus has Rex's rules (its tests are the
// reference):
//
//   - A query matches, best first: a whole id ("block:…"; then nothing
//     else counts), a label (any case), a window's position (1 is first),
//     part of an id: its end, as Rex shows ids, or (atlantis) its start, as
//     atlantis's command line shows them; 4 to 32 hex digits, dashes left
//     out. Only the best rank's matches count: one is resolved, more are
//     ambiguous.
//   - An empty query is the default: the context's own (its client, block,
//     window or session), else the focused block of the active window (or
//     the context block's window), per session in the pool; for clients,
//     the apps connected; for sessions, all.
//   - scope.session (and scope.window, for blocks) narrows the pool; it
//     must resolve to exactly one, or every query fails with what it
//     matched. "" in a scope is its default.
//   - Without session among the kinds, the context's session narrows the
//     pool.

var targetKinds = []string{"session", "window", "block", "client"}

// targetRequestLocked serves both methods.
func (s *Server) targetRequestLocked(method string, a object) (any, error) {
	kinds := strList(a["kinds"])
	seen := map[string]bool{}
	for _, k := range kinds {
		if seen[k] || !slices.Contains(targetKinds, k) {
			return nil, bad("kinds must be unique: session, window, block or client")
		}
		seen[k] = true
	}
	if len(kinds) == 0 || seen["client"] && len(kinds) != 1 {
		return nil, bad("kinds is required, and client must be the only kind")
	}
	scope := asObj(a["scope"])
	if seen["session"] && a["scope"] != nil || (seen["window"] || seen["client"]) && str(scope, "window") != "" {
		return nil, bad("scope is not valid for these kinds")
	}
	pool, scopeMatches, failed := s.targetPoolLocked(a, seen)
	if method == "target.resolve" {
		queries := strList(a["queries"])
		if len(queries) == 0 {
			return nil, bad("queries needs at least one query")
		}
		results := []any{}
		for _, q := range queries {
			var found []object
			switch {
			case failed:
				found = scopeMatches
			case strings.TrimSpace(q) == "":
				found = s.defaultTargetsLocked(a, kinds, pool)
			default:
				found = matchTargets(q, pool)
			}
			results = append(results, targetResult(q, found))
		}
		return object{"results": results}, nil
	}
	completions := []any{}
	if failed {
		return object{"completions": completions}, nil
	}
	prefix := strings.ToLower(strings.TrimSpace(str(a, "prefix")))
	for _, kind := range kinds {
		for _, form := range []string{"label", "ordinal", "id"} {
			var group []object
			for _, t := range pool {
				if str(t, "kind") != kind {
					continue
				}
				value := str(t, "label")
				switch form {
				case "ordinal":
					if kind != "window" {
						continue
					}
					value = strconv.Itoa(t["ordinal"].(int))
				case "id":
					value = shortTargetID(str(t, kind+"_id"))
				}
				if value != "" && strings.HasPrefix(strings.ToLower(value), prefix) {
					group = append(group, object{"value": value, "form": form, "target": t})
				}
			}
			sort.SliceStable(group, func(i, j int) bool {
				x, y := str(group[i], "value"), str(group[j], "value")
				if form == "ordinal" {
					xi, _ := strconv.Atoi(x)
					yi, _ := strconv.Atoi(y)
					return xi < yi
				}
				return strings.ToLower(x) < strings.ToLower(y)
			})
			for _, g := range group {
				completions = append(completions, g)
			}
		}
	}
	return object{"completions": completions}, nil
}

// shortTargetID: an id as atlantis shows it, its first 8 hex digits.
func shortTargetID(id string) string {
	_, hex, _ := strings.Cut(id, ":")
	hex = strings.ReplaceAll(hex, "-", "")
	if len(hex) < 8 {
		return ""
	}
	return hex[:8]
}

func strList(v any) []string {
	raw, _ := v.([]any)
	var out []string
	for _, x := range raw {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func sessionTarget(v *model.Session) object {
	return object{"kind": "session", "session_id": v.ID, "label": v.Label}
}

func windowTarget(v *model.Session, w *model.Window, ordinal int) object {
	return object{"kind": "window", "session_id": v.ID, "window_id": w.ID, "label": w.Label, "ordinal": ordinal}
}

// isTypedID: "kind:" and a uuid.
func isTypedID(q, kind string) bool {
	rest, ok := strings.CutPrefix(q, kind+":")
	if !ok || len(rest) != 36 {
		return false
	}
	for i, c := range rest {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func isHexPart(q string) bool {
	if len(q) < 4 || len(q) > 32 {
		return false
	}
	for _, c := range q {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// matchTargets: the pool's best matches for a query.
func matchTargets(query string, pool []object) []object {
	query = strings.TrimSpace(query)
	kindOf, _, _ := strings.Cut(query, ":")
	wholeID := slices.Contains(targetKinds, kindOf) && isTypedID(query, kindOf)
	part := strings.ToLower(query)
	var found []object
	best := 5
	for _, t := range pool {
		kind := str(t, "kind")
		id := str(t, kind+"_id")
		_, digits, _ := strings.Cut(id, ":")
		digits = strings.ReplaceAll(digits, "-", "")
		rank := 5
		switch {
		case wholeID:
			if query == id {
				rank = 0
			}
		case query != "" && strings.EqualFold(query, str(t, "label")):
			rank = 1
		case kind == "window" && query == strconv.Itoa(t["ordinal"].(int)):
			rank = 2
		case isHexPart(query) && (strings.HasSuffix(digits, part) || strings.HasPrefix(digits, part)):
			rank = 3
		}
		if rank < best {
			found, best = nil, rank
		}
		if rank == best && rank < 5 {
			found = append(found, t)
		}
	}
	return found
}

func targetResult(query string, found []object) object {
	switch len(found) {
	case 1:
		return object{"query": query, "status": "resolved", "target": found[0]}
	case 0:
		return object{"query": query, "status": "not_found", "reason": "no matching target"}
	}
	candidates := make([]any, len(found))
	for i, f := range found {
		candidates[i] = f
	}
	return object{"query": query, "status": "ambiguous", "candidates": candidates}
}

// targetPoolLocked: what queries may match; or, if a scope doesn't resolve
// to one, what it matched (failed).
func (s *Server) targetPoolLocked(a object, kinds map[string]bool) (pool, scopeMatches []object, failed bool) {
	scope, ctx := asObj(a["scope"]), asObj(a["context"])
	sessions := s.sessions
	if q, present := scope["session"]; present {
		var all []object
		for _, v := range s.sessions {
			all = append(all, sessionTarget(v))
		}
		var matches []object
		if q == "" {
			matches = all
			for _, t := range all {
				if t["session_id"] == str(ctx, "session_id") {
					matches = []object{t}
				}
			}
		} else {
			matches = matchTargets(fmt.Sprint(q), all)
		}
		if len(matches) != 1 {
			return nil, matches, true
		}
		sessions = []*model.Session{s.session(str(matches[0], "session_id"))}
	} else if !kinds["session"] && !kinds["client"] {
		if v := s.session(str(ctx, "session_id")); v != nil {
			sessions = []*model.Session{v}
		}
	}
	if kinds["client"] {
		_, scoped := scope["session"]
		for _, c := range s.clients {
			if c.conn == nil || scoped && !c.attached[sessions[0].ID] {
				continue
			}
			pool = append(pool, object{"kind": "client", "client_id": c.id, "label": str(c.info, "label"),
				"where": strings.TrimSpace(str(c.info, "name") + " " + str(c.info, "version"))})
		}
		sort.Slice(pool, func(i, j int) bool { return str(pool[i], "client_id") < str(pool[j], "client_id") })
		return pool, nil, false
	}
	windowID := ""
	if q, present := scope["window"]; present {
		var matches []object
		if q == "" {
			matches = defaultWindows(sessions, ctx)
		} else {
			var all []object
			for _, v := range sessions {
				for i, w := range v.Windows {
					all = append(all, windowTarget(v, w, i+1))
				}
			}
			matches = matchTargets(fmt.Sprint(q), all)
		}
		if len(matches) != 1 {
			return nil, matches, true
		}
		windowID = str(matches[0], "window_id")
	}
	several := len(sessions) > 1
	for _, v := range sessions {
		if kinds["session"] {
			pool = append(pool, sessionTarget(v))
		}
		placed := map[string]bool{}
		for i, w := range v.Windows {
			for _, id := range w.Blocks() {
				placed[id] = true
			}
			if windowID != "" && w.ID != windowID {
				continue
			}
			if kinds["window"] {
				pool = append(pool, windowTarget(v, w, i+1))
			}
			if !kinds["block"] {
				continue
			}
			for _, id := range w.Blocks() {
				if b := v.Blocks[id]; b != nil {
					where := fmt.Sprintf("window %d", i+1)
					if several {
						where += " of " + v.Label
					}
					pool = append(pool, object{"kind": "block", "session_id": v.ID, "window_id": w.ID, "block_id": b.ID,
						"label": b.Label, "where": where})
				}
			}
		}
		if kinds["block"] && windowID == "" {
			var loose []string
			for id := range v.Blocks {
				if !placed[id] {
					loose = append(loose, id)
				}
			}
			sort.Strings(loose)
			for _, id := range loose {
				where := "detached"
				if several {
					where += " in " + v.Label
				}
				pool = append(pool, object{"kind": "block", "session_id": v.ID, "block_id": id,
					"label": v.Blocks[id].Label, "where": where})
			}
		}
	}
	return pool, nil, false
}

// defaultWindows: per session, the context block's window if it is
// there, else the active one.
func defaultWindows(sessions []*model.Session, ctx object) []object {
	var out []object
	for _, v := range sessions {
		w := v.ActiveWindow()
		if pw, _, _ := v.Placement(str(ctx, "block_id")); pw != nil {
			w = pw
		}
		for i, x := range v.Windows {
			if x == w {
				out = append(out, windowTarget(v, w, i+1))
			}
		}
	}
	return out
}

// defaultTargetsLocked: an empty query's answer, for the first of the
// kinds (client, block, window, session) asked for.
func (s *Server) defaultTargetsLocked(a object, kinds []string, pool []object) []object {
	ctx := asObj(a["context"])
	for _, kind := range []string{"client", "block", "window", "session"} {
		if !slices.Contains(kinds, kind) {
			continue
		}
		for _, t := range pool {
			if t["kind"] == kind && str(ctx, kind+"_id") != "" && str(t, kind+"_id") == str(ctx, kind+"_id") {
				return []object{t}
			}
		}
		var out []object
		switch kind {
		case "client":
			for _, t := range pool {
				for _, c := range s.clients {
					if c.id == str(t, "client_id") && str(c.info, "kind") == "app" {
						out = append(out, t)
					}
				}
			}
			return out
		case "session":
			for _, t := range pool {
				if t["kind"] == "session" {
					out = append(out, t)
				}
			}
			return out
		}
		// Windows and blocks: per session in the pool, its default window
		// (a window scope has already narrowed the pool to one).
		var sessions []*model.Session
		for _, v := range s.sessions {
			for _, t := range pool {
				if t["session_id"] == v.ID {
					sessions = append(sessions, v)
					break
				}
			}
		}
		windows := defaultWindows(sessions, ctx)
		if _, scoped := asObj(a["scope"])["window"]; scoped && len(pool) > 0 {
			windows = []object{{"session_id": pool[0]["session_id"], "window_id": pool[0]["window_id"]}}
		}
		for _, w := range windows {
			v := s.session(str(w, "session_id"))
			win := v.Window(str(w, "window_id"))
			for _, t := range pool {
				if t["kind"] != kind || t["window_id"] != w["window_id"] {
					continue
				}
				if kind == "window" || win != nil && t["block_id"] == win.Focused {
					out = append(out, t)
				}
			}
		}
		return out
	}
	return nil
}
