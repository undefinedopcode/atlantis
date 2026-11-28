package term

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// Program resume (OSC 7577), as Superlogical's spec (version 0.5) has it:
// a program tells the terminal how to start it again in its current state,
//
//	ESC ] 7577 ; pid=P:time=T:argv=B64,B64,…[:cwd=B64]:mac=HEX ST
//	ESC ] 7577 ; pid=P:time=T:clear=1:mac=HEX ST
//
// mac being SHA-256 of the body before ":mac=", ":" and the token the
// terminal put in OSC7577_TOKEN for its first process. Records are per
// owner pid; one whose owner has exited is gone. atlantis keeps the most
// recent live one when it saves a session, and starts it again on restore
// (resume.go in the server).
//
// Reports with a bad mac or time are ignored; authenticated reports that are
// malformed, break a limit or need a key this doesn't know are rejected,
// which removes their owner's record. Changes are block events:
// program_resume_changed {pid, argv, cwd?} and program_resume_removed {pid,
// reason}.

const (
	resumeMaxSequence = 64 << 10 // bytes in a report (the spec asks for at least 2048)
	resumeMaxArgs     = 1024     // argv elements (at least 64)
	resumeWindow      = 60       // seconds a report's time may be from now
	resumeEnv         = "OSC7577_TOKEN"
)

// ResumeRecord is one owner's report.
type ResumeRecord struct {
	Pid   int      `json:"pid"`
	Argv  []string `json:"argv"`
	Cwd   string   `json:"cwd,omitempty"`
	Time  int64    `json:"time"`
	First bool     `json:"first,omitempty"` // the owner is the terminal's first process
	// Source is "detected" for a program found in the foreground that
	// never reported (API revision 27): Argv is then its command line.
	Source string `json:"source,omitempty"`
	order  uint64
	gone   time.Time // a detected record's program left the foreground then
}

// NewResumeToken: 32 random characters of [A-Za-z0-9_-].
func NewResumeToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// resumeScanner finds OSC 7577 in a program's output, across reads.
type resumeScanner struct {
	state int // 0 text, 1 ESC, 2 in an OSC, 3 ESC in an OSC
	buf   []byte
	ours  bool // the OSC is 7577's (decided once its number is in)
	skip  bool // too long: dropped
}

var resumePrefix = []byte("7577;")

// scan feeds output; each complete report body goes to report.
func (sc *resumeScanner) scan(data []byte, report func(body string)) {
	for _, c := range data {
		switch sc.state {
		case 0:
			if c == 0x1b {
				sc.state = 1
			}
		case 1:
			if c == ']' {
				sc.state, sc.buf, sc.ours, sc.skip = 2, sc.buf[:0], false, false
			} else if c != 0x1b {
				sc.state = 0
			}
		case 2:
			switch {
			case c == 0x07:
				sc.finish(report)
			case c == 0x1b:
				sc.state = 3
			case c == 0x18 || c == 0x1a: // CAN, SUB: cancelled
				sc.state = 0
			default:
				if !sc.ours && len(sc.buf) < len(resumePrefix) {
					if c != resumePrefix[len(sc.buf)] {
						sc.state = 0 // another OSC: libghostty's business
						continue
					}
					sc.buf = append(sc.buf, c)
					sc.ours = len(sc.buf) == len(resumePrefix)
					continue
				}
				if len(sc.buf) >= resumeMaxSequence {
					sc.skip = true
					continue
				}
				sc.buf = append(sc.buf, c)
			}
		case 3:
			if c == '\\' {
				sc.finish(report)
				continue
			}
			// Another sequence began: this one is unterminated, so dropped.
			sc.state = 1
			if c == ']' {
				sc.state, sc.buf, sc.ours, sc.skip = 2, sc.buf[:0], false, false
			} else if c != 0x1b {
				sc.state = 0
			}
		}
	}
}

func (sc *resumeScanner) finish(report func(string)) {
	sc.state = 0
	if sc.ours && !sc.skip {
		report(string(sc.buf[len(resumePrefix):]))
	}
	sc.buf = sc.buf[:0]
}

// resumeVerdict: what a report comes to.
type resumeVerdict int

const (
	resumeIgnore resumeVerdict = iota // no effect
	resumeReject                      // its owner's record goes
	resumeSet
	resumeClear
)

type resumeReport struct {
	pid  int
	time int64
	argv []string
	cwd  string
}

var resumeKnownKeys = map[string]bool{"pid": true, "time": true, "argv": true, "cwd": true, "clear": true, "need": true}

func isResumeKey(k string) bool {
	if k == "" {
		return false
	}
	for _, c := range k {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

func isResumeValue(v string) bool {
	for _, c := range v {
		ok := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("_.,+/=-", c)
		if !ok {
			return false
		}
	}
	return true
}

func isDecimal(s string) bool {
	if s == "" || s[0] == '0' {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// decodeResumeText: base64 (padding optional) of UTF-8 without control
// characters.
func decodeResumeText(v string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(v)
	}
	if err != nil {
		return "", err
	}
	if !utf8.Valid(raw) {
		return "", errors.New("not UTF-8")
	}
	s := string(raw)
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f {
			return "", errors.New("a control character")
		}
	}
	return s, nil
}

// parseResume checks a report body against the token at now.
func parseResume(body, token string, now time.Time) (resumeReport, resumeVerdict) {
	var rep resumeReport
	if token == "" || body == "?" {
		return rep, resumeIgnore
	}
	i := strings.LastIndex(body, ":mac=")
	if i < 0 {
		return rep, resumeIgnore
	}
	signed, mac := body[:i], body[i+len(":mac="):]
	if len(mac) != 64 || strings.ToLower(mac) != mac {
		return rep, resumeIgnore
	}
	want := sha256.Sum256([]byte(signed + ":" + token))
	got, err := hex.DecodeString(mac)
	if err != nil || subtle.ConstantTimeCompare(got, want[:]) != 1 {
		return rep, resumeIgnore
	}
	// Authenticated. The pid and time first: without them, nothing.
	pairs := map[string]string{}
	malformed := false
	for _, p := range strings.Split(signed, ":") {
		k, v, ok := strings.Cut(p, "=")
		if !ok || !isResumeKey(k) || !isResumeValue(v) {
			malformed = true
			continue
		}
		if _, dup := pairs[k]; dup {
			malformed = true
		}
		pairs[k] = v
	}
	if !isDecimal(pairs["pid"]) || !isDecimal(pairs["time"]) {
		return rep, resumeIgnore
	}
	pid, err1 := strconv.Atoi(pairs["pid"])
	t, err2 := strconv.ParseInt(pairs["time"], 10, 64)
	if err1 != nil || err2 != nil {
		return rep, resumeIgnore
	}
	rep.pid, rep.time = pid, t
	if d := now.Unix() - t; d > resumeWindow || d < -resumeWindow {
		return rep, resumeIgnore
	}
	if malformed {
		return rep, resumeReject
	}
	if need, ok := pairs["need"]; ok {
		for _, k := range strings.Split(need, ",") {
			if !resumeKnownKeys[k] {
				return rep, resumeReject
			}
		}
	}
	argv, hasArgv := pairs["argv"]
	clear, hasClear := pairs["clear"]
	if hasArgv == hasClear {
		return rep, resumeReject
	}
	if hasClear {
		if clear != "1" {
			return rep, resumeReject
		}
		return rep, resumeClear
	}
	parts := strings.Split(argv, ",")
	if len(parts) > resumeMaxArgs {
		return rep, resumeReject
	}
	for i, p := range parts {
		s, err := decodeResumeText(p)
		if err != nil || i == 0 && s == "" {
			return rep, resumeReject
		}
		rep.argv = append(rep.argv, s)
	}
	// The program: a bare name (found on PATH) or an absolute path.
	if prog := rep.argv[0]; strings.HasPrefix(prog, "-") || strings.Contains(prog, "/") && !filepath.IsAbs(prog) {
		return rep, resumeReject
	}
	if v, ok := pairs["cwd"]; ok {
		s, err := decodeResumeText(v)
		if err != nil || !filepath.IsAbs(s) {
			return rep, resumeReject
		}
		rep.cwd = s
	}
	return rep, resumeSet
}

// onResume handles a report; called with t.mu held.
func (t *Terminal) onResume(body string) {
	rep, verdict := parseResume(body, t.resumeToken, time.Now())
	if verdict == resumeIgnore || !t.ownsPid(rep.pid) {
		return
	}
	if last, ok := t.resumeTime[rep.pid]; ok && rep.time < last {
		return // older than one already taken
	}
	switch verdict {
	case resumeReject:
		t.removeResume(rep.pid, "rejected")
	case resumeClear:
		t.resumeTime[rep.pid] = rep.time
		t.removeResume(rep.pid, "clear")
	case resumeSet:
		t.resumeTime[rep.pid] = rep.time
		t.resumeOrder++
		rec := &ResumeRecord{Pid: rep.pid, Argv: rep.argv, Cwd: rep.cwd, Time: rep.time,
			First: rep.pid == t.Pid(), order: t.resumeOrder}
		t.resume[rep.pid] = rec
		p := map[string]any{"pid": rec.Pid, "argv": rec.Argv}
		if rec.Cwd != "" {
			p["cwd"] = rec.Cwd
		}
		t.pending = append(t.pending, Event{"program_resume_changed", p})
	}
}

// ownsPid: the process is alive and in this terminal's session (the first
// process leads it), so a report about it is this terminal's to take.
func (t *Terminal) ownsPid(pid int) bool {
	leader := t.Pid()
	if pid <= 0 || leader <= 0 {
		return false
	}
	sid, err := unix.Getsid(pid)
	return err == nil && sid == leader
}

func (t *Terminal) removeResume(pid int, reason string) {
	if _, ok := t.resume[pid]; !ok {
		return
	}
	delete(t.resume, pid)
	t.pending = append(t.pending, Event{"program_resume_removed", map[string]any{"pid": pid, "reason": reason}})
}

// detectedLinger: how long a detected record stays once its program has
// left the foreground or exited (Rex: about 2 seconds).
const detectedLinger = 2 * time.Second

// Detect updates the records of programs found in the foreground (the
// server's detector, with the rules): fg the foreground process, argv and
// cwd its command line and directory, named whether a detect rule names
// it. A program that reported has its report instead. A detected record
// whose program is no longer in the foreground goes detectedLinger later.
// Changes are program_resume_changed events (reason detected) and
// program_resume_removed (owner_exited).
func (t *Terminal) Detect(fg int, argv []string, cwd string, named bool, now time.Time) {
	t.mu.Lock()
	if t.resumeToken == "" {
		t.mu.Unlock()
		return
	}
	if named && fg > 0 {
		if r := t.resume[fg]; r == nil {
			t.resumeOrder++
			t.resume[fg] = &ResumeRecord{Pid: fg, Argv: argv, Cwd: cwd, Time: now.Unix(), First: fg == t.Pid(),
				Source: "detected", order: t.resumeOrder}
			t.pending = append(t.pending, Event{"program_resume_changed", map[string]any{"pid": fg, "reason": "detected"}})
		}
	}
	for pid, r := range t.resume {
		if r.Source != "detected" {
			continue
		}
		switch {
		case pid == fg && named:
			r.gone = time.Time{}
		case r.gone.IsZero():
			r.gone = now
		case now.Sub(r.gone) >= detectedLinger:
			t.removeResume(pid, "owner_exited")
		}
	}
	t.flushLocked()
}

// DropDetected removes, without an event, detected records keep says no
// to (rules that no longer name them); whether any went.
func (t *Terminal) DropDetected(keep func(ResumeRecord) bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	dropped := false
	for pid, r := range t.resume {
		if r.Source == "detected" && !keep(*r) {
			delete(t.resume, pid)
			dropped = true
		}
	}
	return dropped
}

// pruneResumeLocked drops records whose owners have gone (a detected one
// goes by Detect's clock instead).
func (t *Terminal) pruneResumeLocked() {
	for pid, r := range t.resume {
		if r.Source == "detected" {
			continue
		}
		if t.exit != nil || !t.ownsPid(pid) || syscall.Kill(pid, 0) != nil {
			t.removeResume(pid, "exited")
		}
	}
}

// ResumeRecords: the live records, most recent first.
func (t *Terminal) ResumeRecords() []ResumeRecord {
	t.mu.Lock()
	t.pruneResumeLocked()
	out := make([]ResumeRecord, 0, len(t.resume))
	for _, r := range t.resume {
		out = append(out, *r)
	}
	t.flushLocked()
	sort.Slice(out, func(i, j int) bool { return out[i].order > out[j].order })
	return out
}

// WhenReady calls f once the program looks ready for input: a shell
// prompt (OSC 133 A) seen, or quiet for that long after writing something,
// or max gone by.
func (t *Terminal) WhenReady(max, quiet time.Duration, f func()) {
	go func() {
		start := time.Now()
		for {
			t.mu.Lock()
			ready := t.closed || t.exit != nil || t.prompted ||
				!t.lastOutput.IsZero() && time.Since(t.lastOutput) >= quiet
			t.mu.Unlock()
			if ready || time.Since(start) >= max {
				f()
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
	}()
}
