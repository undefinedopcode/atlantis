package term

import (
	"maps"
	"sort"
	"strings"
	"time"

	ghostty "go.mitchellh.com/libghostty"
)

// Program status (OSC 7501), as Superlogical's spec (revision 0.4) has it:
//
//   - A terminal holds records keyed by id ("" is the root; "a/b" nests
//     under "a"). Each report replaces its record completely.
//   - "clear" removes the record and every one beneath it; with no id, all.
//   - Program exit and a new shell prompt (OSC 133 A) drop working and
//     blocked records; done, error and idle survive.
//   - Past the cap, the least recently updated record is evicted.
//   - A full reset removes everything (libghostty reports it as a clear).
//   - OSC 9;4 progress may stand in for the root record, until the program
//     sends a real report (and again after a full reset).
//
// Changes are block events: program_status_changed {id, record, reason}
// and program_status_removed {ids, reason}.

// MaxStatusRecords is the per-terminal cap (the spec asks for at least 64).
const MaxStatusRecords = 64

type statusRecord struct {
	value    map[string]any
	order    uint64
	inferred bool // from OSC 9;4, not a report
}

var statusStates = map[ghostty.ProgramStatusState]string{
	ghostty.ProgramStatusStateIdle: "idle", ghostty.ProgramStatusStateWorking: "working",
	ghostty.ProgramStatusStateDone: "done", ghostty.ProgramStatusStateBlocked: "blocked",
	ghostty.ProgramStatusStateError: "error",
}

var statusKinds = map[ghostty.ProgramStatusKind]string{
	ghostty.ProgramStatusKindPermission: "permission", ghostty.ProgramStatusKindQuestion: "question",
	ghostty.ProgramStatusKindAuth: "auth",
}

// Called with t.mu held (from VTWrite).
func (t *Terminal) onProgramStatus(_ *ghostty.Terminal, r ghostty.ProgramStatus) {
	t.reported = true
	if r.State == ghostty.ProgramStatusStateClear {
		t.removeStatus("clear", func(id string, _ statusRecord) bool {
			return r.ID == "" || id == r.ID || strings.HasPrefix(id, r.ID+"/")
		})
		return
	}
	state := statusStates[r.State]
	if state == "" {
		return
	}
	v := map[string]any{"state": state}
	for k, s := range map[string]string{"id": r.ID, "app": r.App, "title": r.Title, "msg": r.Message} {
		if s != "" {
			v[k] = s
		}
	}
	if kind := statusKinds[r.Kind]; kind != "" && state == "blocked" {
		v["kind"] = kind
	}
	if r.Progress >= 0 && (state == "working" || state == "blocked") {
		v["progress"] = int(r.Progress)
	}
	t.setStatus(r.ID, v, false, "report")
}

func (t *Terminal) setStatus(id string, v map[string]any, inferred bool, reason string) {
	if t.status == nil {
		t.status = map[string]statusRecord{}
	}
	if _, ok := t.status[id]; !ok && len(t.status) >= MaxStatusRecords {
		oldest, order := "", ^uint64(0)
		for k, rec := range t.status {
			if rec.order < order {
				oldest, order = k, rec.order
			}
		}
		t.removeStatus("evicted", func(k string, _ statusRecord) bool { return k == oldest })
	}
	t.withOwnerLocked(v)
	v["updated_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	t.statusOrder++
	t.status[id] = statusRecord{value: v, order: t.statusOrder, inferred: inferred}
	t.pending = append(t.pending, Event{"program_status_changed", map[string]any{"id": id, "record": t.statusValue(id), "reason": reason}})
}

// statusValue is a record as clients get it, with effective_app: its own
// app, or its nearest ancestor's.
func (t *Terminal) statusValue(id string) map[string]any {
	v := maps.Clone(t.status[id].value)
	app, _ := v["app"].(string)
	for p := id; app == ""; {
		if p == "" {
			break
		}
		if i := strings.LastIndexByte(p, '/'); i >= 0 {
			p = p[:i]
		} else {
			p = ""
		}
		app, _ = t.status[p].value["app"].(string)
	}
	if app != "" {
		v["effective_app"] = app
	}
	return v
}

func (t *Terminal) removeStatus(reason string, match func(string, statusRecord) bool) {
	var ids []string
	for id, rec := range t.status {
		if match(id, rec) {
			delete(t.status, id)
			ids = append(ids, id)
		}
	}
	if len(ids) > 0 {
		sort.Strings(ids)
		t.pending = append(t.pending, Event{"program_status_removed", map[string]any{"ids": ids, "reason": reason}})
	}
}

// dropInProgress: at exit or a new prompt, working and blocked go.
func (t *Terminal) dropInProgress(reason string) {
	t.removeStatus(reason, func(_ string, rec statusRecord) bool {
		s := rec.value["state"]
		return s == "working" || s == "blocked"
	})
}

func (t *Terminal) onSemanticPrompt(_ *ghostty.Terminal, p ghostty.TerminalSemanticPrompt) {
	if p.Kind == ghostty.SemanticPromptStart && p.PromptKind == ghostty.PromptPrimary {
		t.dropInProgress("prompt")
		t.prompted = true
		t.pruneResumeLocked()
	}
}

// onProgress relays OSC 9;4 and, until a real report arrives, maps it to the
// root record.
func (t *Terminal) onProgress(_ *ghostty.Terminal, r ghostty.TerminalProgressReport) {
	state := map[ghostty.TerminalProgressState]string{ghostty.TerminalProgressStateRemove: "remove",
		ghostty.TerminalProgressStateSet: "set", ghostty.TerminalProgressStateError: "error",
		ghostty.TerminalProgressStateIndeterminate: "indeterminate", ghostty.TerminalProgressStatePause: "pause"}[r.State]
	p := map[string]any{"state": state}
	if r.Progress >= 0 {
		p["progress"] = int(r.Progress)
	}
	t.pending = append(t.pending, Event{"progress_report", p})
	if t.reported {
		return
	}
	root, has := t.status[""]
	if has && !root.inferred {
		return
	}
	v := map[string]any{}
	switch r.State {
	case ghostty.TerminalProgressStateSet, ghostty.TerminalProgressStateIndeterminate, ghostty.TerminalProgressStatePause:
		v["state"] = "working"
		if r.State == ghostty.TerminalProgressStateSet && r.Progress >= 0 {
			v["progress"] = int(r.Progress)
		}
	case ghostty.TerminalProgressStateError:
		v["state"] = "error"
	case ghostty.TerminalProgressStateRemove:
		if !has {
			return
		}
		v["state"] = "done"
	default:
		return
	}
	t.setStatus("", v, true, "progress")
}

// onReset: a full reset has removed the records (reported as a clear); OSC
// 9;4 may stand in again.
func (t *Terminal) onReset(*ghostty.Terminal) {
	t.reported = false
}

// ProgramStatus is every record, root first: {records:[{id?, state, …}]}.
func (t *Terminal) ProgramStatus() map[string]any {
	t.mu.Lock()
	defer t.mu.Unlock()
	ids := make([]string, 0, len(t.status))
	for id := range t.status {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	records := make([]any, 0, len(ids))
	for _, id := range ids {
		records = append(records, t.statusValue(id))
	}
	return map[string]any{"records": records}
}

// withOwnerLocked adds owner {pid, name} to an event or record: the
// foreground process as the program's report arrives, which Rex counts as
// the one that made it (title_changed, pwd_changed, status records).
func (t *Terminal) withOwnerLocked(v map[string]any) map[string]any {
	if p := t.foregroundLocked(); p > 0 && t.ProcessName != nil {
		if name := t.ProcessName(p); name != "" {
			v["owner"] = map[string]any{"pid": p, "name": name}
		}
	}
	return v
}
