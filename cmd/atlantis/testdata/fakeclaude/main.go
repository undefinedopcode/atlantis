// fakeclaude stands in for Claude Code in tests: a process named claude
// that takes any flags, says what it was given, writes its pid to
// $FAKE_CLAUDE_PIDFILE, and waits to be ended.
package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	fmt.Println("fake-claude:", strings.Join(os.Args[1:], " "))
	if f := os.Getenv("FAKE_CLAUDE_PIDFILE"); f != "" {
		os.WriteFile(f, []byte(fmt.Sprint(os.Getpid())), 0o600)
	}
	for {
		time.Sleep(time.Hour)
	}
}
