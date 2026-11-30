package tmuximport

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// shape writes a Rex layout compactly: pane, h(ratio a b), v(ratio a b).
func shape(n map[string]any) string {
	if b, ok := n["block"]; ok {
		return b.(map[string]any)["pane"].(string)
	}
	s := n["split"].(map[string]any)
	d := "v"
	if s["direction"] == "horizontal" {
		d = "h"
	}
	return fmt.Sprintf("%s(%v %s %s)", d, s["ratio"], shape(s["before"].(map[string]any)), shape(s["after"].(map[string]any)))
}

func rex(t *testing.T, layout string) string {
	t.Helper()
	n, err := ParseLayout(layout)
	if err != nil {
		t.Fatal(err)
	}
	return shape(n.Rex(func(p string) map[string]any { return map[string]any{"pane": p} }))
}

func TestClassicLayouts(t *testing.T) {
	for _, c := range []struct{ layout, want string }{
		{"b25d,80x24,0,0,0", "%0"},
		// Side by side, then the right half stacked.
		{"a3f2,160x48,0,0{80x48,0,0,1,79x48,81,0[79x24,81,0,2,79x23,81,25,3]}", "h(0.5031 %1 v(0.5106 %2 %3))"},
		// Three in a row: the first, then the other two.
		{"1e1f,160x48,0,0{53x48,0,0,3,53x48,54,0,4,52x48,108,0,5}", "h(0.3354 %3 h(0.5048 %4 %5))"},
	} {
		if got := rex(t, c.layout); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.layout, got, c.want)
		}
	}
	for _, bad := range []string{"", "nochecksum", "a3f2,160x48,0,0{80x48,0,0,1", "a3f2,160x48,0,0,1 junk", "a3f2,160x48,0,0[]"} {
		if _, err := ParseLayout(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestJSONLayouts(t *testing.T) {
	// As tmux next-3.9 gives it.
	layout := `{"V":2,"L":{"t":"h","w":160,"h":48,"x":0,"y":0,"c":[{"t":"p","w":80,"h":48,"x":0,"y":0,"l":1,"i":0,"I":"%0"},` +
		`{"t":"v","w":79,"h":48,"x":81,"y":0,"c":[{"t":"p","w":79,"h":24,"x":81,"y":0,"i":1,"I":"%1"},{"t":"p","w":79,"h":23,"x":81,"y":25,"a":true,"i":2,"I":"%2"}]}]}}`
	if got := rex(t, layout); got != "h(0.5031 %0 v(0.5106 %1 %2))" {
		t.Errorf("got %s", got)
	}
	n, _ := ParseLayout(layout)
	if got := strings.Join(n.Panes(), " "); got != "%0 %1 %2" {
		t.Errorf("panes %s", got)
	}
	for _, bad := range []string{`{"V":2}`, `{"V":2,"L":{"t":"x"}}`, `{"V":2,"L":{"t":"h","c":[]}}`, `{"V":2,"L":{"t":"p"}}`, `{`} {
		if _, err := ParseLayout(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

// Against a real tmux, on a server of its own.
func TestLiveTmux(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("no tmux")
	}
	sock := fmt.Sprintf("atlantis-test-%d", time.Now().UnixNano())
	tm := Tmux{Args: []string{"-L", sock}}
	run := func(args ...string) {
		t.Helper()
		if _, err := tm.run(args...); err != nil {
			t.Fatal(err)
		}
	}
	run("-f", "/dev/null", "new-session", "-d", "-s", "work", "-n", "code", "-x", "120", "-y", "40", "-c", "/tmp", "exec /bin/sh")
	t.Cleanup(func() { exec.Command("tmux", "-L", sock, "kill-server").Run() })
	run("split-window", "-h", "-t", "=work:code", "-c", "/", "exec /bin/sh")
	run("new-window", "-t", "=work", "-n", "logs", "-c", "/tmp", "exec /bin/sh")
	run("select-window", "-t", "=work:code")
	run("send-keys", "-t", "=work:code.0", "echo marker-$((6*7))", "Enter")

	if s, err := tm.Sessions(); err != nil || strings.Join(s, ",") != "work" {
		t.Fatalf("sessions %v %v", s, err)
	}
	ws, err := tm.Windows("work")
	if err != nil || len(ws) != 2 || ws[0].Name != "code" || !ws[0].Active || ws[1].Active {
		t.Fatalf("windows %+v %v", ws, err)
	}
	if got := len(ws[0].Layout.Panes()); got != 2 {
		t.Fatalf("code's panes: %d", got)
	}
	panes, err := tm.Panes("work")
	if err != nil || len(panes) != 3 {
		t.Fatalf("panes %v %v", panes, err)
	}
	first := panes[ws[0].Layout.Panes()[0]]
	if first.Cwd != "/tmp" || first.Command != "sh" || first.Pid <= 0 || !strings.HasPrefix(first.TTY, "/dev/") {
		t.Fatalf("first pane %+v", first)
	}
	var captured string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		b, _ := tm.Capture(first.ID)
		if captured = string(b); strings.Contains(captured, "marker-42") {
			break
		}
	}
	if !strings.Contains(captured, "marker-42") {
		t.Fatalf("capture %q", captured)
	}
	j, _ := json.Marshal(ws[0].Layout.Rex(func(p string) map[string]any { return map[string]any{"pane": p} }))
	if !strings.Contains(string(j), `"direction":"horizontal"`) {
		t.Fatalf("rex %s", j)
	}
	if err := tm.Kill("work"); err != nil {
		t.Fatal(err)
	}
	if _, err := tm.Sessions(); err == nil {
		t.Fatal("the session is still there")
	}
}
