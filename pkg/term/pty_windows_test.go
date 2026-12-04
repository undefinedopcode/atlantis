package term

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/undefinedopcode/atlantis/pkg/proc"
)

// Where security software refuses job objects, a program runs without one:
// what it started is still its (Foreground, sameSession) and ends with it
// (Hangup), found by parents instead.
func TestNoJob(t *testing.T) {
	for _, without := range []bool{false, true} {
		t.Run(map[bool]string{false: "job", true: "no job"}[without], func(t *testing.T) { testJob(t, without) })
	}
}

func testJob(t *testing.T, without bool) {
	{
		noJobs = without
		defer func() { noJobs = false }()
		// cmd starts ping, which runs a while, and waits for it.
		conn, p, err := startPty(exec.Command("cmd.exe", "/c", "ping -n 30 127.0.0.1 >NUL"), 80, 24)
		if err != nil {
			t.Fatalf("without a job %v: %v", without, err)
		}
		cp := p.(*conProcess)
		if (cp.job == 0) != without {
			t.Fatalf("without a job %v: job %v", without, cp.job)
		}
		go func() {
			buf := make([]byte, 4096)
			for {
				if _, err := conn.Read(buf); err != nil {
					return
				}
			}
		}()
		var child int
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && child == 0; time.Sleep(100 * time.Millisecond) {
			for _, c := range proc.Children(cp.pid) {
				child = c
			}
		}
		if child == 0 {
			t.Fatalf("without a job %v: cmd started nothing", without)
		}
		if fg, err := conn.(*conPty).Foreground(); err != nil || fg != child {
			t.Errorf("without a job %v: Foreground %d, %v; want %d", without, fg, err, child)
		}
		if !sameSession(cp.pid, child) {
			if !without && underWine() {
				// Wine's IsProcessInJob says no (Wine 10); its job lists work.
				t.Logf("under Wine, IsProcessInJob doesn't find ping")
			} else {
				t.Errorf("without a job %v: ping isn't the program's", without)
			}
		}
		if sameSession(cp.pid, os.Getpid()) {
			t.Errorf("without a job %v: the test is the program's", without)
		}
		done := make(chan int, 1)
		go func() { done <- p.Wait() }()
		p.Hangup()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("without a job %v: the program didn't end", without)
		}
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && processAlive(child); time.Sleep(100 * time.Millisecond) {
		}
		if processAlive(child) {
			t.Errorf("without a job %v: ping outlived the program", without)
		}
		conn.Close()
	}
}

// underWine: ntdll has Wine's wine_get_version.
func underWine() bool {
	return windows.NewLazySystemDLL("ntdll.dll").NewProc("wine_get_version").Find() == nil
}
