package proc

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

// A child in a directory of its own, described while it runs.
func TestDescribe(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("no process information on " + runtime.GOOS)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir()) // macOS: /var is /private/var
	if err != nil {
		t.Fatal(err)
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	cmd := exec.Command(sleep, "30")
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	pid := cmd.Process.Pid
	// Until the exec has happened, the child is a copy of the test; and
	// Linux can name it a moment before its arguments can be read.
	deadline := time.Now().Add(5 * time.Second)
	for (Name(pid) != "sleep" || len(Argv(pid)) < 2) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	if got := Name(pid); got != "sleep" {
		t.Errorf("Name = %q", got)
	}
	if got := Cwd(pid); got != dir {
		t.Errorf("Cwd = %q, want %q", got, dir)
	}
	if got := Argv(pid); !slices.Equal(got, []string{sleep, "30"}) {
		t.Errorf("Argv = %q", got)
	}
	if got, _ := filepath.EvalSymlinks(Exe(pid)); got == "" || filepath.Base(got) == "" {
		t.Errorf("Exe = %q", Exe(pid))
	} else if want, _ := filepath.EvalSymlinks(sleep); got != want {
		// coreutils' sleep may be a multi-call binary; its name is enough.
		t.Logf("Exe = %q (sleep is %q)", got, want)
	}
	if got := Parent(pid); got != os.Getpid() {
		t.Errorf("Parent = %d, want %d", got, os.Getpid())
	}
	if got := UID(pid); got != os.Getuid() {
		t.Errorf("UID = %d, want %d", got, os.Getuid())
	}
	if got := Parent(os.Getpid()); got != os.Getppid() {
		t.Errorf("Parent(self) = %d, want %d", got, os.Getppid())
	}
}

func TestNoSuchProcess(t *testing.T) {
	const pid = 1 << 30
	if Cwd(pid) != "" || Argv(pid) != nil || Exe(pid) != "" || Name(pid) != "" || Parent(pid) != 0 {
		t.Error("a process that isn't there is described")
	}
}
