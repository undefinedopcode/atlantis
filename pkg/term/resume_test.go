package term

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// The spec's test vectors (version 0.5), with its example token.
const specToken = "dummy-token-replace-me"

var specNow = time.Unix(1795543200, 0)

func signResume(body, token string) string {
	sum := sha256.Sum256([]byte(body + ":" + token))
	return body + ":mac=" + hex.EncodeToString(sum[:])
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestParseResumeVectors(t *testing.T) {
	clear := "pid=74877:time=1795543200:clear=1:mac=c30603369f98fef581a4098be889175b0c74f0641e49f8b25f4326cb38f97c93"
	if rep, v := parseResume(clear, specToken, specNow); v != resumeClear || rep.pid != 74877 {
		t.Fatalf("clear vector: %v %+v", v, rep)
	}
	nvim := "pid=74877:time=1795543200:argv=bnZpbQ==,LVM=,L2hvbWUvdXNlci8ubG9jYWwvc3RhdGUvbnZpbS9zZXNzaW9ucy84ZjJjMWQudmlt:mac=9dbb99bfb856749a87563839d7ce9062818d78cf25909db93f309e0cd3b1909b"
	rep, v := parseResume(nvim, specToken, specNow)
	if v != resumeSet || strings.Join(rep.argv, " ") != "nvim -S /home/user/.local/state/nvim/sessions/8f2c1d.vim" {
		t.Fatalf("nvim vector: %v %+v", v, rep)
	}
	wrap := "pid=90412:time=1795543200:argv=cmVzdW1lLXdyYXA=,c3No,ZGV2Ym94:mac=e76149d0ba54a83570ffab0583867dacdfa23928ba9d18604f0badea88b62b65"
	if rep, v := parseResume(wrap, specToken, specNow); v != resumeSet || strings.Join(rep.argv, " ") != "resume-wrap ssh devbox" {
		t.Fatalf("wrapper vector: %v %+v", v, rep)
	}
	// Ignored: another token, stale, the future, no mac, the query.
	for name, c := range map[string]struct {
		body, token string
		now         time.Time
	}{
		"token":  {nvim, "another-token-entirely", specNow},
		"stale":  {nvim, specToken, specNow.Add(61 * time.Second)},
		"future": {nvim, specToken, specNow.Add(-61 * time.Second)},
		"no mac": {"pid=1:time=1795543200:clear=1", specToken, specNow},
		"query":  {"?", specToken, specNow},
		"off":    {nvim, "", specNow},
	} {
		if _, v := parseResume(c.body, c.token, c.now); v != resumeIgnore {
			t.Errorf("%s: %v, not ignored", name, v)
		}
	}
	// Rejected (authenticated, but wrong).
	base := "pid=5:time=1795543200"
	for name, body := range map[string]string{
		"relative program": base + ":argv=" + b64("./run.sh"),
		"option program":   base + ":argv=" + b64("-x"),
		"empty program":    base + ":argv=," + b64("x"),
		"relative cwd":     base + ":argv=" + b64("vim") + ":cwd=" + b64("src"),
		"clear and argv":   base + ":argv=" + b64("vim") + ":clear=1",
		"neither":          base,
		"unknown need":     base + ":argv=" + b64("vim") + ":need=later",
		"control char":     base + ":argv=" + b64("vim") + "," + b64("a\nb"),
		"bad base64":       base + ":argv=" + "!!!",
		"duplicate key":    base + ":argv=" + b64("vim") + ":argv=" + b64("vi"),
	} {
		if _, v := parseResume(signResume(body, specToken), specToken, specNow); v != resumeReject {
			t.Errorf("%s: %v, not rejected", name, v)
		}
	}
	// Accepted: unknown keys ignored, known needs, a cwd, unpadded base64.
	body := base + ":argv=" + strings.TrimRight(b64("vi"), "=") + ",:cwd=" + b64("/tmp") + ":later=x:need=cwd,argv"
	if rep, v := parseResume(signResume(body, specToken), specToken, specNow); v != resumeSet || rep.cwd != "/tmp" ||
		len(rep.argv) != 2 || rep.argv[1] != "" {
		t.Fatalf("lenient report: %v %+v", v, rep)
	}
}

func TestResumeScanner(t *testing.T) {
	var got []string
	var sc resumeScanner
	stream := "text\x1b]0;title\x07more\x1b]7577;a=1:b=2\x1b\\x\x1b]7577;c=3\x07\x1b]7577;cut\x1b[0m\x1b]75;no\x07"
	// A byte at a time: reports split across reads.
	for i := 0; i < len(stream); i++ {
		sc.scan([]byte{stream[i]}, func(b string) { got = append(got, b) })
	}
	if strings.Join(got, "|") != "a=1:b=2|c=3" {
		t.Fatalf("scanned %q", got)
	}
	got = nil
	sc.scan([]byte("\x1b]7577;"+strings.Repeat("x", resumeMaxSequence+10)+"\x07\x1b]7577;ok\x07"), func(b string) { got = append(got, b) })
	if strings.Join(got, "|") != "ok" {
		t.Fatalf("an oversized report: %q", got)
	}
}

// A shell reports itself (it is the first process), then a child reports;
// the child exiting removes its record; clear removes the shell's.
func TestResumeLive(t *testing.T) {
	script := `report() { body="pid=$1:time=$(date +%s):$2"; mac=$(printf '%s' "$body:$OSC7577_TOKEN" | sha256sum | cut -c1-64); printf '\033]7577;%s:mac=%s\033\\' "$body" "$mac"; }
report $$ "argv=$(printf sleep | base64),$(printf 30 | base64):cwd=$(printf /tmp | base64)"
sh -c 'echo child $$ > "$0"; exec sleep 0.6' ` + "$CHILD" + ` & sleep 0.2; report $(cat "$CHILD" | cut -d" " -f2) "argv=$(printf vim | base64)"
report 99999999 "argv=$(printf nope | base64)"
wait; sleep 0.3; echo checkpoint; read x; report $$ clear=1; echo cleared; sleep 5`
	child := t.TempDir() + "/child"
	os.Setenv("CHILD", child)
	defer os.Unsetenv("CHILD")
	if _, err := os.Stat("/usr/bin/sha256sum"); err != nil {
		t.Skip("no sha256sum")
	}
	tm, err := Start(Options{Command: []string{"sh", "-c", script}, Cols: 80, Rows: 10, ResumeToken: NewResumeToken()})
	if err != nil {
		t.Fatal(err)
	}
	events := make(chan Event, 64)
	tm.OnEvents = func(es []Event) {
		for _, e := range es {
			events <- e
		}
	}
	tm.Run()
	defer tm.Close()
	first := next(t, events, "program_resume_changed")
	if fmt.Sprint(first["argv"]) != "[sleep 30]" || first["cwd"] != "/tmp" || first["pid"] != tm.Pid() {
		t.Fatalf("the shell's report: %v", first)
	}
	childRec := next(t, events, "program_resume_changed")
	if fmt.Sprint(childRec["argv"]) != "[vim]" {
		t.Fatalf("the child's report: %v", childRec)
	}
	recs := tm.ResumeRecords()
	if len(recs) != 2 || recs[0].Argv[0] != "vim" || recs[1].First != true || recs[0].First {
		t.Fatalf("records: %+v", recs)
	}
	// The child exits: its record goes (pruned when asked); the stranger's
	// report (pid not in this terminal) was never taken.
	time.Sleep(1200 * time.Millisecond)
	recs = tm.ResumeRecords()
	if len(recs) != 1 || recs[0].Argv[0] != "sleep" {
		t.Fatalf("after the child exited: %+v", recs)
	}
	tm.Write([]byte("\n"))
	deadline := time.Now().Add(3 * time.Second)
	for len(tm.ResumeRecords()) != 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if recs := tm.ResumeRecords(); len(recs) != 0 {
		t.Fatalf("after clear: %+v", recs)
	}
}
