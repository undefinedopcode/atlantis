package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/pkg/model"
	"github.com/undefinedopcode/atlantis/pkg/term"
)

// Sessions across restarts.
//
// With Options.Persist, the sessions' structure (windows, layers, splits,
// labels, focus, zoom, ids) and each terminal's directory, size and shell
// are written to <state>/sessions.json every few seconds when they change.
// A clean shutdown also keeps each terminal's scrollback. The next start
// rebuilds the sessions with new shells in those directories, the old
// scrollback above a marker. Programs that said how to start them again
// (OSC 7577, resume.go) are; otherwise a block that ran something else
// comes back as a shell.

const (
	savedVersion  = 1
	saveEvery     = 5 * time.Second
	maxScrollback = 256 << 10 // per terminal, the most recent
)

type savedState struct {
	Version  int           `json:"version"`
	SavedAt  time.Time     `json:"saved_at"`
	Sessions []model.Saved `json:"sessions"`
}

func (s *Server) sessionsFile() string {
	return filepath.Join(s.opts.StateDir, "sessions.json")
}

// snapshotLocked is the saved form; with scrollback, each terminal's too.
func (s *Server) snapshotLocked(scrollback bool) savedState {
	st := savedState{Version: savedVersion, Sessions: []model.Saved{}}
	live := map[string]string{}
	liveEnv := map[string]termEnv{}
	for _, v := range s.sessions {
		st.Sessions = append(st.Sessions, v.SaveWith(func(b *model.Block) map[string]any {
			if tb := tunnelOf(b); tb != nil {
				return tunnelSaved(tb)
			}
			if o := onboardingOf(b); o != nil {
				return onboardingSaved(o)
			}
			t := termOf(b)
			if t == nil {
				return nil
			}
			live[b.ID] = s.shells[b.ID]
			size := t.Size()
			extra := map[string]any{"cwd": blockDir(t), "columns": size["columns"], "rows": size["rows"]}
			if sh := s.shells[b.ID]; sh != "" {
				extra["shell"] = sh
			}
			if te := s.envs[b.ID]; len(te) > 0 {
				liveEnv[b.ID] = te
				extra["env"] = te.saved()
			}
			if s.opts.ProgramResume {
				if r := s.resumeOf(t); r != nil {
					extra["resume"] = r
				}
			}
			if scrollback {
				// Not the prompt the shell is waiting at: a restored one draws
				// its own.
				if text, err := t.Format("vt", term.FormatOptions{Trim: true, Unwrap: true, BeforePrompt: true}); err == nil && text != "" {
					extra["scrollback"] = lastLines(lineEnds(text), maxScrollback)
				}
			}
			return extra
		}, func(b *model.Block) bool { return tunnelOf(b) != nil || onboardingOf(b) != nil }))
	}
	s.shells, s.envs = live, liveEnv
	return st
}

// lineEnds makes every line end in CRLF, so the text replays from the left.
func lineEnds(s string) string {
	var b bytes.Buffer
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' && (i == 0 || s[i-1] != '\r') {
			b.WriteByte('\r')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// lastLines keeps the last n bytes, from a line's start.
func lastLines(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[len(s)-n:]
	if i := bytes.IndexByte([]byte(s), '\n'); i >= 0 {
		s = s[i+1:]
	}
	return s
}

func (s *Server) writeSavedLocked(st savedState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if bytes.Equal(data, s.lastSaved) {
		return nil
	}
	st.SavedAt = time.Now()
	stamped, _ := json.Marshal(st)
	if err := os.MkdirAll(s.opts.StateDir, 0o700); err != nil {
		return err
	}
	tmp := s.sessionsFile() + ".tmp"
	if err := os.WriteFile(tmp, stamped, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.sessionsFile()); err != nil {
		return err
	}
	s.lastSaved = data
	return nil
}

// saver writes the layout when it changes, until the server closes.
func (s *Server) saver() {
	tick := time.NewTicker(saveEvery)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
		case <-s.stopSaving:
			return
		}
		s.mu.Lock()
		if !s.closed {
			if err := s.writeSavedLocked(s.snapshotLocked(false)); err != nil {
				s.opts.Logf("saving sessions: %v", err)
			}
		}
		s.mu.Unlock()
	}
}

// RestoreSessions rebuilds the sessions saved by the last run, then keeps
// saving. It does nothing without Options.Persist.
func (s *Server) RestoreSessions() (int, error) {
	if !s.opts.Persist || s.opts.StateDir == "" {
		return 0, nil
	}
	defer func() { go s.saver() }()
	data, err := os.ReadFile(s.sessionsFile())
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var st savedState
	if err := json.Unmarshal(data, &st); err != nil {
		return 0, fmt.Errorf("%s: %w", s.sessionsFile(), err)
	}
	if st.Version != savedVersion {
		return 0, fmt.Errorf("%s: version %d, not %d", s.sessionsFile(), st.Version, savedVersion)
	}
	when := st.SavedAt.Local().Format("2006-01-02 15:04")
	s.clearResumeFiles()
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, sv := range st.Sessions {
		if s.session(sv.ID) != nil {
			continue
		}
		v, err := sv.Restore()
		if err != nil {
			s.opts.Logf("restoring: %v", err)
			continue
		}
		extras := map[string]map[string]any{}
		for _, b := range sv.Blocks {
			extras[b.ID] = b.Extra
		}
		for id, b := range v.Blocks {
			if err := s.restoreBlock(v.ID, b, extras[id], when); err != nil {
				if err != errFSNotRestored {
					s.opts.Logf("restoring %s: %v", id, err)
				}
				v.RemoveBlock(id)
			}
		}
		// Kept with no blocks, as before the restart: a session lasts until
		// session.destroy.
		s.sessions = append(s.sessions, v)
		s.noteShapeLocked(v)
		n++
	}
	return n, nil
}

// The restore banner, and the escape sequences around it in a saved
// screen's text.
var (
	bannerRE = regexp.MustCompile(`^── restored: the server restarted \(saved ([^;)]*)(?:; earlier ([^;)]*))?(?:;.*)?\) ──$`)
	escapeRE = regexp.MustCompile("\x1b\\[[0-9;:?<=>]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)|\x1b[()][0-9A-Za-z]|\x1b[=>78]")
)

// maxEarlier: the earlier saves a banner lists.
const maxEarlier = 3

// lastBanner: a saved screen's text without the restore banner it ends
// with (nothing ran after that restart), and the saves the banner listed,
// newest first; or the text as it was.
func lastBanner(text string) (string, []string) {
	rest := strings.TrimRight(text, "\r\n")
	for rest != "" {
		i := strings.LastIndexByte(rest, '\n')
		last := strings.TrimSpace(escapeRE.ReplaceAllString(rest[i+1:], ""))
		if last == "" { // only escape sequences: the line before
			if i < 0 {
				break
			}
			rest = strings.TrimRight(rest[:i], "\r")
			continue
		}
		m := bannerRE.FindStringSubmatch(last)
		if m == nil {
			break
		}
		times := []string{m[1]}
		for _, e := range strings.Split(m[2], ", ") {
			if e = strings.TrimSpace(e); e != "" && e != "…" {
				times = append(times, e)
			}
		}
		if i < 0 {
			return "", times
		}
		return rest[:i+1], times
	}
	return text, nil
}

// errFSNotRestored: fs blocks are left out of a restore, as in Rex; their
// clients have gone with the server.
var errFSNotRestored = errors.New("fs blocks are not restored")

func (s *Server) restoreBlock(sessionID string, b *model.Block, extra map[string]any, when string) error {
	if b.Creator == fsCreator {
		return errFSNotRestored
	}
	if b.Creator == tunnelCreator {
		return s.restoreTunnel(sessionID, b, extra)
	}
	if b.Creator == onboardingCreator {
		restoreOnboarding(b, extra)
		return nil
	}
	if b.Creator != terminalCreator || b.Flavor != shellFlavor {
		return fmt.Errorf("can't restore a %s block", b.Flavor)
	}
	saved, _ := extra["shell"].(string)
	opts := term.Options{Shell: restoreShell(saved, s.opts.Shell)}
	te, _ := parseTermEnv(extra["env"]) // one that's no good is left out
	opts.Env, opts.Unset = te.apply(nil)
	if len(te) > 0 {
		s.envs[b.ID] = te // a save drops it if the block doesn't start
	}
	opts.Cwd, _ = extra["cwd"].(string)
	if fi, err := os.Stat(opts.Cwd); opts.Cwd == "" || !filepath.IsAbs(opts.Cwd) || err != nil || !fi.IsDir() {
		opts.Cwd, _ = os.UserHomeDir()
	}
	if c, ok := extra["columns"].(float64); ok && c >= 2 && c <= 1000 {
		opts.Cols = int(c)
	}
	if r, ok := extra["rows"].(float64); ok && r >= 2 && r <= 1000 {
		opts.Rows = int(r)
	}
	var prelude []byte
	text, _ := extra["scrollback"].(string)
	// Nothing ran since the last restart: its banner goes, and its saves
	// are listed in this one's.
	text, earlier := lastBanner(text)
	if strings.TrimSpace(text) != "" {
		prelude = append([]byte(strings.TrimRight(text, "\r\n")), "\x1b[0m\r\n"...)
	}
	plan, note := s.planResume(extra)
	if len(earlier) > maxEarlier {
		earlier = append(earlier[:maxEarlier:maxEarlier], "…")
	}
	if len(earlier) > 0 {
		when += "; earlier " + strings.Join(earlier, ", ")
	}
	line := fmt.Sprintf("restored: the server restarted (saved %s)", when)
	if plan != nil {
		line += "; resuming " + resumeText(plan.argv)
	} else if note != "" {
		line += "; " + note
	}
	banner := func(line string) []byte {
		return append(append([]byte{}, prelude...), fmt.Sprintf("\x1b[0m\x1b[2m── %s ──\x1b[0m\r\n", line)...)
	}
	if plan != nil && plan.first {
		// The program was the terminal's first process: it is again.
		ro := opts
		ro.Command = plan.argv
		ro.Env = append(append([]string(nil), ro.Env...), plan.env...)
		if plan.cwd != "" {
			ro.Cwd = plan.cwd
		}
		err := s.startTerminal(sessionID, b, ro, true, 250*time.Millisecond, banner(line))
		if err == nil {
			return nil
		}
		line = fmt.Sprintf("restored: the server restarted (saved %s); couldn't resume %s: %v", when, resumeText(plan.argv[:1]), err)
		plan = nil
	}
	if err := s.startTerminal(sessionID, b, opts, true, 250*time.Millisecond, banner(line)); err != nil {
		return err
	}
	if plan != nil {
		s.typeResume(termOf(b), plan)
	}
	return nil
}

// restoreShell: the shell a terminal was created with (a path, or a name
// found on PATH, such as fish or wsl.exe), as Rex keeps it; if it's gone,
// the server's.
func restoreShell(saved, def string) string {
	if saved == "" {
		return def
	}
	if _, err := exec.LookPath(saved); err != nil {
		return def
	}
	return saved
}

// stopLocked asks the process to stop (server.stop), after this reply.
func (s *Server) stopLocked(c *client, a object) (any, error) {
	if !c.principal.Local() {
		return nil, &apiError{"forbidden", "stopping the server needs the local Unix socket"}
	}
	if s.opts.Stop == nil {
		return nil, &apiError{"not_supported", "this server can't be stopped from the API"}
	}
	if idle, _ := a["if_idle"].(bool); idle {
		others := 0
		for _, o := range s.clients {
			if o != c && o.conn != nil && o.info["kind"] != "cli" {
				others++
			}
		}
		if len(s.sessions) > 0 || others > 0 {
			return nil, &apiError{"conflict", fmt.Sprintf("the server has %d session(s) and %d other client(s)", len(s.sessions), others)}
		}
	}
	// discard: the sessions end for good, not kept for the next start.
	s.discard, _ = a["discard"].(bool)
	go func() {
		time.Sleep(100 * time.Millisecond) // let the reply go
		s.opts.Stop()
	}()
	return object{}, nil
}
