package resume

// The built-in rules: Claude Code, Codex and OpenCode.
//
// Claude Code's flags are from its --help. Kept: those that shape the
// session (model, permissions, tools, prompts, settings, plugins, MCP).
// Dropped: those that pick a session or start a task, which --resume does
// instead (--continue, --session-id, --fork-session, --from-pr, …), and
// those that only make sense once (--file downloads, --worktree and --tmux
// set up a place the resumed program is already in). Not listed, so never
// resumed: print and SDK modes (--print, --output-format, …), and runs
// that aren't an interactive session here (--background, --cloud,
// --desktop, --no-session-persistence).

var claudeFlags = map[string]Flag{
	// Kept.
	"--add-dir":                            {true, ValuesMany},
	"--agent":                              {true, ValuesOne},
	"--agents":                             {true, ValuesOne},
	"--allow-dangerously-skip-permissions": {true, ValuesNone},
	"--allowedTools":                       {true, ValuesMany},
	"--allowed-tools":                      {true, ValuesMany},
	"--append-system-prompt":               {true, ValuesOne},
	"--append-system-prompt-file":          {true, ValuesOne},
	"--autocompact":                        {true, ValuesOne},
	"--ax-screen-reader":                   {true, ValuesNone},
	"--bare":                               {true, ValuesNone},
	"--betas":                              {true, ValuesMany},
	"--brief":                              {true, ValuesNone},
	"--chrome":                             {true, ValuesNone},
	"--no-chrome":                          {true, ValuesNone},
	"--dangerously-skip-permissions":       {true, ValuesNone},
	"-d":                                   {true, ValuesOptional},
	"--debug":                              {true, ValuesOptional},
	"--debug-file":                         {true, ValuesOne},
	"--disable-slash-commands":             {true, ValuesNone},
	"--disallowedTools":                    {true, ValuesMany},
	"--disallowed-tools":                   {true, ValuesMany},
	"--effort":                             {true, ValuesOne},
	"--exclude-dynamic-system-prompt-sections": {true, ValuesNone},
	"--fallback-model":                         {true, ValuesOne},
	"--ide":                                    {true, ValuesNone},
	"--mcp-config":                             {true, ValuesMany},
	"--model":                                  {true, ValuesOne},
	"-n":                                       {true, ValuesOne},
	"--name":                                   {true, ValuesOne},
	"--permission-mode":                        {true, ValuesOne},
	"--plugin-dir":                             {true, ValuesOne},
	"--plugin-url":                             {true, ValuesOne},
	"--remote-control":                         {true, ValuesOptional},
	"--remote-control-session-name-prefix":     {true, ValuesOne},
	"--restricted":                             {true, ValuesNone},
	"--safe-mode":                              {true, ValuesNone},
	"--setting-sources":                        {true, ValuesOne},
	"--settings":                               {true, ValuesOne},
	"--strict-mcp-config":                      {true, ValuesNone},
	"--system-prompt":                          {true, ValuesOne},
	"--system-prompt-file":                     {true, ValuesOne},
	"--system-prompt-snapshot":                 {true, ValuesOne},
	"--tools":                                  {true, ValuesMany},
	"--verbose":                                {true, ValuesNone},
	// Dropped.
	"-c":             {false, ValuesNone},
	"--continue":     {false, ValuesNone},
	"-r":             {false, ValuesOptional},
	"--resume":       {false, ValuesOptional},
	"--session-id":   {false, ValuesOne},
	"--fork-session": {false, ValuesNone},
	"--from-pr":      {false, ValuesOptional},
	"--teleport":     {false, ValuesOptional},
	"--file":         {false, ValuesMany},
	"-w":             {false, ValuesOptional},
	"--worktree":     {false, ValuesOptional},
	"--tmux":         {false, ValuesOptional},
}

func builtinRules() []*Rule {
	claude := &Rule{Name: "claude", Program: "claude", Source: "built in", HasFlag: true,
		Command: []Elem{{Words: []string{"--resume"}}, {Match: "uuid"}}, Flags: map[string]Flag{}}
	for k, v := range claudeFlags {
		claude.Flags[k] = v
	}
	return []*Rule{
		claude,
		{Name: "codex", Program: "codex", Source: "built in",
			Command: []Elem{{Words: []string{"resume"}}, {Match: "uuid"}}},
		{Name: "opencode", Program: "opencode", Source: "built in",
			Command: []Elem{{Words: []string{"--session"}}, {Match: "id"}}},
	}
}

// ClaudeRule is the built-in Claude Code rule, for the hook that reports
// for it.
func ClaudeRule() *Rule { return builtinRules()[0] }
