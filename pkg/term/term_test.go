package term

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// collect reads a stream until want appears in it or time runs out.
func collect(t *testing.T, s *Stream, want string) []byte {
	t.Helper()
	var got []byte
	deadline := time.After(5 * time.Second)
	for {
		for {
			data, ok := s.Read(uint64(len(got)), 64<<10)
			if !ok || len(data) == 0 {
				break
			}
			got = append(got, data...)
		}
		if bytes.Contains(got, []byte(want)) {
			return got
		}
		select {
		case <-s.Wait():
		case <-time.After(50 * time.Millisecond):
		case <-deadline:
			t.Fatalf("no %q in %q", want, got)
		}
	}
}

func run(t *testing.T, argv ...string) *Terminal {
	t.Helper()
	tm, err := Start(Options{Command: argv, Cols: 40, Rows: 10})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tm.Close)
	return tm
}

func TestStreamSnapshotOutputAndExit(t *testing.T) {
	tm := run(t, "sh", "-c", "printf 'ready\\n'; read x; printf 'got %s\\n' \"$x\"; exit 3")
	exited := make(chan int, 1)
	tm.OnExit = func(code int) { exited <- code }
	tm.Run()

	s, err := tm.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, s, "ready")
	if !bytes.HasPrefix(got, []byte("GHOSTSNP\x01\x00")) {
		t.Fatalf("no snapshot magic: %q", got[:16])
	}
	resize := fmt.Sprintf("\x1b_rex1;%d;{\"cell_height_px\":16,\"cell_width_px\":8,\"cols\":40,\"rows\":10,\"type\":\"resize\"}\x1b\\", s.Nonce)
	if !bytes.Contains(got, []byte(resize)) {
		t.Fatalf("no resize marker after the snapshot")
	}

	// Typing goes through the key encoder: plain keys, then Enter.
	for _, k := range []map[string]any{{"key": "key_h", "text": "h"}, {"key": "key_i", "text": "i"}, {"key": "enter"}} {
		if err := tm.Key(k); err != nil {
			t.Fatal(err)
		}
	}
	got = collect(t, s, "got hi")
	select {
	case code := <-exited:
		if code != 3 {
			t.Fatalf("exit code %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no exit")
	}
	collect(t, s, `{"exit_code":3,"type":"child_exited"}`)

	// A second stream starts from a snapshot holding what was on screen.
	s2, err := tm.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if s2.Nonce == s.Nonce {
		t.Fatal("each stream has its own nonce")
	}
	snap := collect(t, s2, "child_exited")
	if !bytes.Contains(snap, []byte("got hi")) {
		t.Fatal("the snapshot has the screen")
	}
}

func TestResizeOwnerAndMarker(t *testing.T) {
	tm := run(t, "sh", "-c", "sleep 1; stty size; sleep 5")
	var mu sync.Mutex
	var events []Event
	tm.OnEvents = func(es []Event) { // from more than one goroutine
		mu.Lock()
		defer mu.Unlock()
		for _, e := range es {
			if e.Name != "process_changed" {
				events = append(events, e)
			}
		}
	}
	tm.Run()
	s, _ := tm.OpenStream()
	// No owner: a resize applies, and makes no one the owner.
	if ch, err := tm.Resize("client:b", 90, 20, 0, 0); err != nil || !ch {
		t.Fatalf("resize with no owner: %v %v", ch, err)
	}
	if tm.Owner() != "" {
		t.Fatal("a resize took the terminal")
	}
	tm.SetOwner("client:a")
	// Not the owner: kept, not applied.
	if ch, _ := tm.Resize("client:b", 120, 40, 0, 0); ch {
		t.Fatal("a resize from another client applied")
	}
	if ch, err := tm.Resize("client:a", 100, 30, 9, 18); err != nil || !ch {
		t.Fatalf("resize: %v %v", ch, err)
	}
	if ch, _ := tm.Resize("client:a", 100, 30, 9, 18); ch {
		t.Fatal("unchanged")
	}
	got := collect(t, s, "30 100")
	if !strings.Contains(string(got), `"cols":100,"owner":"client:a","rows":30`) {
		t.Fatal("resize marker names the owner")
	}
	mu.Lock()
	first := append([]Event(nil), events...)
	mu.Unlock()
	if len(first) == 0 || first[0].Name != "size_changed" {
		t.Fatalf("events %v", first)
	}
	// The new owner's size, cell size kept.
	tm.SetOwner("client:b")
	if sz := tm.Size(); sz["columns"] != 120 || sz["rows"] != 40 || sz["cell_width_px"] != 9 || sz["owner"] != "client:b" {
		t.Fatalf("after the owner changed: %v", sz)
	}
	// One that never asked leaves the size as it is.
	tm.ForgetClient("client:a")
	tm.SetOwner("client:a")
	if sz := tm.Size(); sz["columns"] != 120 || len(sz["desired"].([]any)) != 1 {
		t.Fatalf("an owner with no size: %v", sz)
	}
	if _, err := tm.Resize("x", 0, 10, 0, 0); err == nil {
		t.Fatal("bad size")
	}
}

func TestPasteAndCloseEndsStreams(t *testing.T) {
	tm := run(t, "cat")
	tm.Run()
	s, _ := tm.OpenStream()
	tm.Paste("pasted\r")
	collect(t, s, "pasted")
	if err := tm.Key(map[string]any{"key": "nonsense"}); err == nil {
		t.Fatal("unknown key")
	}
	tm.Close()
	select {
	case <-s.Done():
	case <-time.After(time.Second):
		t.Fatal("stream not ended")
	}
	if !s.Gone() {
		t.Fatal("ended because the block went")
	}
	if err := tm.Paste("x"); err != ErrClosed {
		t.Fatal("closed")
	}
}

// A stream holds at least the last ReplayBytes (and at most twice that,
// trimmed in one go rather than on every append).
func TestStreamReplayWindow(t *testing.T) {
	s := &Stream{notify: make(chan struct{}, 1), done: make(chan struct{})}
	s.append(bytes.Repeat([]byte("a"), ReplayBytes))
	s.append([]byte("bcd"))
	if !s.Holds(0) || !s.Holds(ReplayBytes+3) || s.Holds(ReplayBytes+4) {
		t.Fatal("under twice ReplayBytes, it's all held")
	}
	s.append(bytes.Repeat([]byte("e"), ReplayBytes)) // past twice: trimmed to the last ReplayBytes
	end := uint64(2*ReplayBytes + 3)
	if s.Holds(end-ReplayBytes-1) || !s.Holds(end-ReplayBytes) || !s.Holds(end) || s.Holds(end+1) {
		t.Fatal("trimmed to the last ReplayBytes")
	}
	data, ok := s.Read(end-ReplayBytes, 2)
	if !ok || string(data) != "ee" {
		t.Fatalf("read %q", data)
	}
	data, _ = s.Read(end-2, 10)
	if string(data) != "ee" {
		t.Fatalf("read the end %q", data)
	}
	// Many small appends past the limit don't copy each time: the array
	// is reused.
	before := cap(s.buf)
	for range 1000 {
		s.append([]byte("x"))
	}
	if cap(s.buf) != before {
		t.Fatalf("reallocated: cap %d, was %d", cap(s.buf), before)
	}
}

func TestThemeMarkerAndQuery(t *testing.T) {
	tm := run(t, "sh", "-c", "sleep 0.3; printf '\\033]11;?\\033\\\\'; cat")
	tm.Run()
	s, _ := tm.OpenStream()
	if err := tm.SetTheme("client:a", map[string]any{"background": "#102030", "palette": []any{"1=#ff0000"}}); err != nil {
		t.Fatal(err)
	}
	collect(t, s, `"background":"#102030","cursor":"default","foreground":"default","palette":["1=#ff0000"],"type":"theme"}`)
	// A second stream gets the theme after its snapshot.
	s2, _ := tm.OpenStream()
	collect(t, s2, `"type":"theme"`)
	if err := tm.SetTheme("client:a", map[string]any{"background": "blue"}); err == nil {
		t.Fatal("a bad colour")
	}
	// The program asked for the background: the answer is typed back to it
	// (cat echoes it), as rgb:1010/2020/3030.
	collect(t, s, "rgb:1010/2020/3030")
}

// status runs a shell script that prints OSC 7501 reports and collects the
// terminal's status events.
func statusTerm(t *testing.T, script string) (*Terminal, chan Event) {
	t.Helper()
	tm := run(t, "sh", "-c", script)
	events := make(chan Event, 100)
	tm.OnEvents = func(es []Event) {
		for _, e := range es {
			if strings.HasPrefix(e.Name, "program_status") || e.Name == "progress_report" {
				events <- e
			}
		}
	}
	return tm, events
}

func next(t *testing.T, events chan Event, name string) map[string]any {
	t.Helper()
	timeout := time.After(5 * time.Second)
again:
	select {
	case e := <-events:
		if e.Name == "process_changed" && name != e.Name {
			goto again // foreground checks come and go with the output
		}
		if e.Name != name {
			t.Fatalf("got %s %v, want %s", e.Name, e.Payload, name)
		}
		return e.Payload
	case <-timeout:
		t.Fatalf("no %s", name)
	}
	return nil
}

const osc = `printf '\033]7501;%s\033\\'`

func TestProgramStatus(t *testing.T) {
	// "msg" and "title" are base64: SGk= is "Hi".
	tm, events := statusTerm(t, fmt.Sprintf(
		osc+"; "+osc+"; "+osc+"; "+osc+"; read x; "+osc+"; read x; exit 0",
		"state=working:app=cargo:progress=40",
		"state=blocked:kind=question:id=build/test:msg=SGk=",
		"state=done:id=deploy",
		"state=bogus",
		"state=clear:id=build"))
	tm.Run()
	p := next(t, events, "program_status_changed")
	rec := p["record"].(map[string]any)
	if p["id"] != "" || rec["state"] != "working" || rec["progress"] != 40 || rec["effective_app"] != "cargo" || p["reason"] != "report" {
		t.Fatalf("root %v", p)
	}
	p = next(t, events, "program_status_changed")
	rec = p["record"].(map[string]any)
	if p["id"] != "build/test" || rec["kind"] != "question" || rec["msg"] != "Hi" || rec["effective_app"] != "cargo" {
		t.Fatalf("nested %v (app inherited from the root)", p)
	}
	next(t, events, "program_status_changed") // deploy: done
	// The bogus state was ignored; the query shows three records, root first.
	recs := tm.ProgramStatus()["records"].([]any)
	if len(recs) != 3 || recs[0].(map[string]any)["id"] != nil || recs[1].(map[string]any)["id"] != "build/test" {
		t.Fatalf("records %v", recs)
	}
	tm.Write([]byte("\r"))
	if p := next(t, events, "program_status_removed"); fmt.Sprint(p["ids"]) != "[build/test]" || p["reason"] != "clear" {
		t.Fatalf("clear removes beneath: %v", p)
	}
	// Exit drops working (the root) and keeps done.
	tm.Write([]byte("\r"))
	if p := next(t, events, "program_status_removed"); fmt.Sprint(p["ids"]) != "[]" && fmt.Sprint(p["ids"]) != "[ ]" && p["reason"] != "exit" {
		t.Fatalf("exit %v", p)
	}
	recs = tm.ProgramStatus()["records"].([]any)
	if len(recs) != 1 || recs[0].(map[string]any)["id"] != "deploy" {
		t.Fatalf("after exit %v", recs)
	}
}

func TestProgramStatusFromProgressAndPrompt(t *testing.T) {
	tm, events := statusTerm(t, `printf '\033]9;4;1;30\033\\'; read x; printf '\033]133;A\033\\'; read x; `+
		fmt.Sprintf(osc, "state=idle")+`; printf '\033]9;4;1;50\033\\'; read x`)
	tm.Run()
	next(t, events, "progress_report")
	p := next(t, events, "program_status_changed")
	if p["reason"] != "progress" || p["record"].(map[string]any)["progress"] != 30 {
		t.Fatalf("OSC 9;4 stands in for the root: %v", p)
	}
	tm.Write([]byte("\r"))
	if p := next(t, events, "program_status_removed"); p["reason"] != "prompt" {
		t.Fatalf("a prompt drops working: %v", p)
	}
	tm.Write([]byte("\r"))
	next(t, events, "program_status_changed") // idle, a real report
	next(t, events, "progress_report")
	// After a real report, OSC 9;4 no longer touches the root.
	select {
	case e := <-events:
		t.Fatalf("unexpected %s %v", e.Name, e.Payload)
	case <-time.After(300 * time.Millisecond):
	}
	if rec := tm.ProgramStatus()["records"].([]any)[0].(map[string]any); rec["state"] != "idle" {
		t.Fatalf("root %v", rec)
	}
}

func TestProgramStatusFeatureQuery(t *testing.T) {
	tm := run(t, "sh", "-c", `sleep 0.2; printf '\033]7501;?\033\\'; cat`)
	tm.Run()
	s, _ := tm.OpenStream()
	// The terminal answers to the program; cat echoes it, as ^[ for ESC.
	// Ghostty lists the states and kinds it accepts after the "?" (the
	// specification requires only the "?").
	collect(t, s, "^[]7501;?:states=idle,working,done,blocked,error:kinds=permission,question,auth^[\\")
}

func TestKnownKey(t *testing.T) {
	for _, k := range []string{"ctrl+n", "n", "cmd+left", "f5", "enter", "tab", "esc", "space", "home", "page_up",
		"backspace", "pageup", "shift+pagedown", "ctrl+[KeyN]", "[ArrowLeft]", "alt+[Digit1]", "ctrl++", "ctrl+]", "shift+1"} {
		if !KnownKey(k) {
			t.Errorf("%s: unknown", k)
		}
	}
	for _, k := range []string{"ctrl+notakey", "[KeyNope]", "[]", "frobnicate"} {
		if KnownKey(k) {
			t.Errorf("%s: known", k)
		}
	}
}

// The server's own terminal and multiplexer aren't a block's: a block that
// inherited TMUX would ask that tmux about itself (Claude Code turns its
// fullscreen renderer off when a tmux -CC client is attached there).
func TestServerTerminalIdentityNotInherited(t *testing.T) {
	for _, e := range []string{"TMUX=/tmp/tmux-1/default,1,1", "TMUX_PANE=%1", "TERM_PROGRAM=tmux", "STY=1.x", "OSC7577_TOKEN=x"} {
		if inherited(e) {
			t.Errorf("%s is passed on", e)
		}
	}
	for _, e := range []string{"HOME=/h", "PATH=/bin", "TMUXINATOR_CONFIG=/x", "LANG=C"} {
		if !inherited(e) {
			t.Errorf("%s isn't passed on", e)
		}
	}
}

// Clear, as Rex's: the cursor's line kept at the top; at a shell prompt
// (OSC 133) a form feed for the shell to draw it again; on the alternate
// screen, nothing.
func TestClear(t *testing.T) {
	text := func(tm *Terminal) string {
		s, _ := tm.Format("text", FormatOptions{Trim: true})
		return strings.TrimRight(s, "\n")
	}
	settle := func(tm *Terminal, want string) bool {
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if strings.Contains(text(tm), want) {
				return true
			}
		}
		return false
	}
	run1 := func(script string) *Terminal {
		tm := run(t, "sh", "-c", script)
		tm.Run()
		return tm
	}

	plain := run1(`printf '1\n2\n3\n$ '; sleep 5; true`)
	if !settle(plain, "$") {
		t.Fatalf("no prompt: %q", text(plain))
	}
	plain.Clear()
	if got := text(plain); got != "$" {
		t.Errorf("plain: %q, want the prompt's line alone, at the top", got)
	}

	prompt := run1(`printf '1\n2\n\033]133;A\007$ \033]133;B\007'; exec cat -v`)
	if !settle(prompt, "$") {
		t.Fatalf("no prompt: %q", text(prompt))
	}
	prompt.Clear()
	if !settle(prompt, "^L") || strings.Contains(text(prompt), "1") {
		t.Errorf("at a prompt: %q, want the screen erased and ^L typed", text(prompt))
	}

	alt := run1(`printf 'main\n\033[?1049hALT'; sleep 5; true`)
	if !settle(alt, "ALT") {
		t.Fatalf("no alternate screen: %q", text(alt))
	}
	alt.Clear()
	time.Sleep(100 * time.Millisecond)
	if got := text(alt); !strings.Contains(got, "ALT") {
		t.Errorf("alternate screen: %q, want it left alone", got)
	}
}
