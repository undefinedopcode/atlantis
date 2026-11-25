package term

import (
	"bytes"
	"fmt"
	"strings"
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
	var events []Event
	tm.OnEvents = func(e []Event) { events = append(events, e...) }
	tm.Run()
	s, _ := tm.OpenStream()
	if ch, err := tm.Resize("client:a", 100, 30, 9, 18); err != nil || !ch {
		t.Fatalf("resize: %v %v", ch, err)
	}
	if ch, _ := tm.Resize("client:a", 100, 30, 9, 18); ch {
		t.Fatal("unchanged")
	}
	if tm.Owner() != "client:a" {
		t.Fatal("owner")
	}
	got := collect(t, s, "30 100")
	if !strings.Contains(string(got), `"cols":100,"owner":"client:a","rows":30`) {
		t.Fatal("resize marker names the owner")
	}
	if len(events) == 0 || events[0].Name != "size_changed" {
		t.Fatalf("events %v", events)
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

func TestStreamReplayWindow(t *testing.T) {
	s := &Stream{notify: make(chan struct{}, 1), done: make(chan struct{})}
	s.append(bytes.Repeat([]byte("a"), ReplayBytes))
	s.append([]byte("bcd"))
	if s.Holds(0) || !s.Holds(3) || !s.Holds(ReplayBytes+3) || s.Holds(ReplayBytes+4) {
		t.Fatal("holds only the last ReplayBytes")
	}
	data, ok := s.Read(ReplayBytes, 10)
	if !ok || string(data) != "bcd" {
		t.Fatalf("read %q", data)
	}
}

func TestThemeMarkerAndQuery(t *testing.T) {
	tm := run(t, "sh", "-c", "sleep 0.3; printf '\\033]11;?\\033\\\\'; cat")
	tm.Run()
	s, _ := tm.OpenStream()
	if err := tm.SetTheme(map[string]any{"background": "#102030", "palette": []any{"1=#ff0000"}}); err != nil {
		t.Fatal(err)
	}
	collect(t, s, `"background":"#102030","cursor":"default","foreground":"default","palette":["1=#ff0000"],"type":"theme"}`)
	// A second stream gets the theme after its snapshot.
	s2, _ := tm.OpenStream()
	collect(t, s2, `"type":"theme"`)
	if err := tm.SetTheme(map[string]any{"background": "blue"}); err == nil {
		t.Fatal("a bad colour")
	}
	// The program asked for the background: the answer is typed back to it
	// (cat echoes it), as rgb:1010/2020/3030.
	collect(t, s, "rgb:1010/2020/3030")
}
