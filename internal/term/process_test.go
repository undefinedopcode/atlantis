package term

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func comm(pid int) string {
	b, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	return strings.TrimSpace(string(b))
}

// A look through ObserveForeground (the process call) counts as one: the
// foreground it finds is generation 1 at once, and the timed look after the
// start finds nothing new, so there is no second event for the same
// process. Input to a program that has exited looks, and finds none.
func TestObserveForeground(t *testing.T) {
	if _, err := os.Stat("/proc/self/comm"); err != nil {
		t.Skip("no /proc")
	}
	tm := run(t, "sleep", "0.6")
	tm.ProcessName = comm
	events := make(chan Event, 16)
	tm.OnEvents = func(es []Event) {
		for _, e := range es {
			if e.Name == "process_changed" {
				events <- e
			}
		}
	}
	exited := make(chan int, 1)
	tm.OnExit = func(code int) { exited <- code }
	tm.Run()
	if fg := tm.ObserveForeground(); fg != tm.Pid() {
		t.Fatalf("foreground %d, want the program %d", fg, tm.Pid())
	}
	e := <-events
	if e.Payload["generation"] != 1 || e.Payload["pid"] != tm.Pid() {
		t.Fatalf("first: %v", e.Payload)
	}
	select {
	case e := <-events:
		t.Fatalf("the same process again: %v", e.Payload)
	case <-time.After(3 * foregroundDelay):
	}
	<-exited
	tm.Write([]byte("x"))
	select {
	case e := <-events:
		if e.Payload["generation"] != 2 || e.Payload["pid"] != 0 {
			t.Fatalf("after the exit: %v", e.Payload)
		}
	case <-time.After(time.Second):
		t.Fatal("no look after input to the exited program")
	}
}

// title_changed and pwd_changed name their owner, as Rex does: the
// foreground process as the report arrives.
func TestReportOwner(t *testing.T) {
	if _, err := os.Stat("/proc/self/comm"); err != nil {
		t.Skip("no /proc")
	}
	tm := run(t, "sh", "-c", `printf '\033]2;hi\007'; printf '\033]7;file://h/tmp\007'; sleep 1; true`) // not exec'd: still sh
	tm.ProcessName = comm
	events := make(chan Event, 16)
	tm.OnEvents = func(es []Event) {
		for _, e := range es {
			events <- e
		}
	}
	tm.Run()
	for _, name := range []string{"title_changed", "pwd_changed"} {
		p := next(t, events, name)
		owner, _ := p["owner"].(map[string]any)
		if owner["pid"] != tm.Pid() || owner["name"] != "sh" {
			t.Errorf("%s: owner %v, want sh (%d)", name, p["owner"], tm.Pid())
		}
	}
}
