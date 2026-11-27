package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/internal/proc"
	"github.com/undefinedopcode/atlantis/internal/resume"
)

// Claude Code's resume records, kept by terminal.
//
// A terminal that gives out a token (atlantis's, Rex's) takes Claude Code's
// resume report (OSC 7577) itself. Elsewhere, a tmux pane say, the report
// goes nowhere, so the SessionStart hook also keeps the last one for each
// terminal in the state directory (claude-sessions/<terminal>.json):
// claude --resume <id> as the rule has it, the process and its directory.
// `atlantis import tmux` looks a pane's up by its terminal, and believes it
// only while that process is still claude on that terminal.

type claudeRecord struct {
	Argv []string `json:"argv"`
	Pid  int      `json:"pid"`
	Cwd  string   `json:"cwd,omitempty"`
	TTY  string   `json:"tty"`
	Time int64    `json:"time"`
}

func claudeRecordsDir() string { return filepath.Join(defaultStateDir(), "claude-sessions") }

// claudeRecordFile: where a terminal's record is ("/dev/pts/3": dev-pts-3.json).
func claudeRecordFile(tty string) string {
	name := strings.Trim(strings.ReplaceAll(tty, "/", "-"), "-")
	return filepath.Join(claudeRecordsDir(), name+".json")
}

// saveClaudeRecord keeps the record for Claude Code's terminal, or says
// why it didn't.
func saveClaudeRecord(in hookInput, now time.Time) string {
	pid, argv, why := claudeResumeArgv(in)
	if why != "" {
		return why
	}
	tty := proc.TTY(pid)
	if tty == "" {
		return "claude has no terminal"
	}
	if defaultStateDir() == "" {
		return "no state directory"
	}
	rec := claudeRecord{Argv: argv, Pid: pid, Cwd: proc.Cwd(pid), TTY: tty, Time: now.Unix()}
	data, _ := json.Marshal(rec)
	if err := os.MkdirAll(claudeRecordsDir(), 0o700); err != nil {
		return err.Error()
	}
	file := claudeRecordFile(tty)
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err.Error()
	}
	if err := os.Rename(tmp, file); err != nil {
		return err.Error()
	}
	return ""
}

// claudeRecordFor: the record for a terminal, while the process it names
// is still Claude Code on that terminal; else why not.
func claudeRecordFor(tty string) (*claudeRecord, string) {
	data, err := os.ReadFile(claudeRecordFile(tty))
	if err != nil {
		return nil, "no record (Claude Code's session hook didn't run there: atlantis skill setup)"
	}
	var rec claudeRecord
	if err := json.Unmarshal(data, &rec); err != nil || len(rec.Argv) == 0 || rec.Pid <= 0 {
		return nil, "its record can't be read"
	}
	if rec.TTY != tty || proc.TTY(rec.Pid) != tty {
		return nil, "its record is for another process"
	}
	if _, ok := resume.ProgramArgs(resume.ClaudeRule(), resume.Live(rec.Pid, 0)); !ok {
		return nil, fmt.Sprintf("process %d isn't claude any more", rec.Pid)
	}
	return &rec, ""
}
