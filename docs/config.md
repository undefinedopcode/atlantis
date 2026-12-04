# Configuration, keymaps and actions

atlantis reads Rex's Lua configuration: `$REX_CONFIG`, else
`$XDG_CONFIG_HOME/rex/init.lua` (`~/.config/rex/init.lua`), or `--config
PATH`. A missing file is an empty configuration. The file runs with Lua's
standard libraries and the server's permissions; `require` finds modules
beside it. Reload with `server.config_reload` (Unix socket only) or
`SIGHUP`. A file that fails to load leaves the previous one in use, and
the error appears in `client.keymap`'s diagnostics.

As in Rex, `rex.action` needs a `name` (lowercase letters, digits and
`_`: a dotted name belongs to a client or a block type), a non-empty
`title` and `run`; `description`, `category`, `keywords` (strings), `args`
(a JSON Schema, with a `type`, or `{name = "string"}` shorthand: `string`,
`number`, `integer`, `boolean`, `object`, `array` or `any`, `?` for
optional) and `repeats` (a boolean) are checked too. A mistake leaves the
action out with an error and the rest still loads; a field Rex doesn't
know is a warning. A second action of the same name replaces the first,
with a warning. Actions are defined while the file loads: `rex.action` in
a running action or handler is an error.

`rex.invoke(name, args?)` runs one of the file's own actions with the
caller's `ctx` and returns its result and `nil`, or `nil` and why
(`unknown action "x"`, its Lua error); calls nest up to 16 deep. An
action's own body can't `coroutine.yield` (a coroutine it creates can).

```lua
rex.action{
  name = 'new_shell', title = 'New Shell', category = 'Session',
  run = function(ctx, args)          -- ctx: client_id, origin, session_id?, block_id?
    return rex.call('session.new_window', {
      session_id = ctx.session_id,
      layout = rex.layout.block{flavor = 'com.superlogical.terminal.shell', options = {}},
    })
  end,
}
rex.bind('ctrl+shift+n', 'new_shell')           -- 'a>b' is a sequence
rex.bind('resize/h', 'pane.resize', {dx = -1})  -- 'mode/keys' binds in a mode
rex.unbind('ctrl+shift+t')                      -- drops the client's default
rex.mode('resize', {exclusive = true})
rex.host{label = 'Build host', endpoints = {'build.example.ts.net'}}
```

Layouts: `rex.layout.block{flavor, options}` is one block;
`rex.layout.horizontal(ratio, a, b)` puts `a` beside `b` (`a` gets `ratio`
of the width) and `rex.layout.vertical(ratio, a, b)` stacks them, as in Rex.
`rex.layout.split(direction, ratio, before, after)` is atlantis's older
spelling of the same thing. A bigger example, written for PuddleJumper and
loading on Rex and atlantis alike, is PuddleJumper's `examples/rex/init.lua`.

While an action runs:

| | |
|---|---|
| `rex.call(method, payload)` | any control method, as the client that ran the action: the reply, or `nil` and `"<code>: <message>"` (not raised, as in Rex) |
| `rex.session.<method>(args)` | `rex.call('session.<method>', args)` with the action's `session_id` filled in when left out: `rex.session.view{}`, `rex.session.new_split{anchor_id = ctx.block_id, direction = 'horizontal', side = 'after', layout = …}` |
| `rex.exec(argv, opts?)` | runs a program on the server's machine (no shell) and waits: `{code, ok, stdout, stderr, timed_out?, signal?}` (`code` is -1 when a signal ended it), or `nil` and why when it can't start. `opts`: `cwd`, `env` (`{NAME = value}`, `false` removes one), `clear_env`, `stdin`, `timeout` (seconds; SIGTERM, then SIGKILL 2 s later), `stdout = false` / `stderr = false`. Works while the file loads too |
| `rex.exec.start(argv, opts?)` | starts one without waiting and returns a handle: `h:wait([seconds])` (the result above, or `nil, "timeout"`), `h:write(data)`, `h:close_stdin()`, `h:kill([signal])` (SIGTERM, a name or a number), `h:running()`, `h.pid`. Beside `rex.exec`'s options: `stdin = true` keeps stdin open for `h:write`; `stdout` / `stderr` may be functions called with each piece of output (delivered during `h:wait`, and by a script while it idles); `detach = true`. Unless detached, a command stops when the action or top level that started it returns; one a script's handler or timer starts stops when the script ends (as Rex 1.0.2 does, though its docs say the handler) |
| `rex.json.encode(v)`, `rex.json.decode(s)` | JSON; decode gives `nil` and why for bad JSON |
| `rex.perform(action, args?)` | atlantis only (Rex has none, so a configuration that uses it fails there): runs one of the calling app's own actions now (`client_perform_requested`) and gives its result; from a command line, fails |
| `rex.block.call(creator, method, args?)` | a block method on the block the action runs for, as Rex's: `rex.block.call('com.superlogical.terminal', 'write', {data = 'git status\r'})`. Gives the result, or `nil` and `"<code>: <message>"` (not raised); an action run without a block gets `nil, "bad_request: …"` |
| `rex.client.queue(action, args?)` | as Rex: one of the caller's own actions, for it to perform once the action has returned. It comes back to the caller in `client.action`'s `client_actions`, in order (the server performs none); a failed action's are dropped |
| `rex.ui.input{title, placeholder?, value?, confirm?}` | the text, or `nil, 'cancelled'` |
| `rex.ui.pick{title, items = {{id, title?, …}}, multiple?, allow_other?}` | the id (ids if `multiple`; `{text}` for another answer), or `nil, 'cancelled'` |
| `rex.log(…)` | to the server log |

Prompts need a client at API revision 17 or later. Actions run one at a
time per configuration (a Lua state isn't concurrent), so one waiting on
a prompt holds up others until it is answered.

## Resume rules

After a restart, a terminal whose program said how to start it again
(OSC 7577, docs/protocol.md) runs that command, if a rule trusts it. Rules
are settings, as in Rex:

```lua
rex.set("resume.trust.claude.dir", { "~/code", "/srv/work" })   -- only there
rex.set("resume.trust.claude.flags.--dangerously-skip-permissions", false)
rex.set("resume.trust.codex", false)                            -- never
rex.set("resume.trust.nvim", {
  command = { "nvim", "-S", rex.match.under("~/.local/state/nvim/sessions") },
})
rex.set("resume.trust.lazygit", { command = { "lazygit" }, dir = "~/code" })
rex.set("resume.trust.claude.flags.--model", "drop")            -- still takes 1 value
rex.set("resume.trust.claude.env.MY_HOME", "keep")              -- comes back with it
rex.set("resume.trust.amp", {
  command = { { "amp", "ampcode" }, "threads", "continue", rex.match.uuid { prefix = "T-" } },
})
rex.set("resume.trust.crush.except", { "run", "server" })       -- crush run isn't resumed
rex.set("resume.defaults", false)                               -- no built-in rules
rex.set("resume.trust.ssh", {                                   -- a program that never reports
  command = { "ssh", rex.match.any },
  flags = { ["-A"] = "keep", ["-p"] = { "keep", values = 1 } },
  detect = true,
})
```

- **Built in**, as Rex 1.0.2 has them (pkg/resume/builtin.go is generated
  from its `rex config check --json`): `claude` (`claude --resume <uuid>`:
  44 flags kept, such as `--model` and `--permission-mode`, 12 dropped,
  such as `--continue`; `--print` and other flags aren't listed, so such a
  run isn't resumed; except `mcp`, `ultrareview`, `attach`, `agents`),
  `codex` (`codex resume <uuid>`), `copilot` (`copilot --resume <uuid>`),
  `crush` (`crush --session <uuid>`, except `run`, `server`), `gemini`
  (`gemini --resume <uuid>`), `opencode` (`opencode --session <id>`), `pi`
  (`pi --session <uuid>`) and `vibe` (`vibe --resume <uuid>`). Most keep
  their agent's home directory variable (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`,
  `CRUSH_DATA_DIR`, `GEMINI_CLI_HOME`, `OPENCODE_DB`, `PI_CODING_AGENT_DIR`).
- **A rule** is `command` (the program's name, which matches only that
  name, or an absolute path, or a list of them; then strings, `{ "a", "b" }`
  for either, `rex.match.uuid`, `rex.match.id` (1–128 letters, digits, `_`),
  `rex.match.name` (such as `my-proj`, `1234.tty.host` or `deploy/web`: up
  to 255 of letters, digits, `_.@:/-`, not starting with `.`, `-` or `/`,
  and no path element starting with `.`) or `rex.match.under(dir)`; the
  first three take `{ prefix = "T-" }`, fixed text before what they match),
  `flags` (`["--x"] = "keep"`, `"drop"` or `"refuse"`, or
  `{ "keep", values = "none" | 1 | "optional" | "many" }`; `"refuse"` and
  `false` leave the flag out, so a program started with it isn't resumed),
  `dir` (one or a list; `~` is the server's home; `false` for anywhere),
  `except` (words that, as the first plain argument, mean there is no
  session to bring back, such as `crush run`; needs `flags`, which say
  which arguments are a flag's values) and `env` (`{ NAME = "keep" | "drop" }`,
  see below). A rule without `flags` trusts its command with nothing after
  it. A flag's action may also be named: `{ action = "keep", values = 1 }`.
- **env** (Rex's API revision 31): the variables a rule keeps come back
  with the program, from the environment it was started with (an empty one
  too), and are saved with the record; at the restart the rule then in
  force must still keep each one. `program_resume_records` lists a trusted
  record's as `env` (`NAME=value`, sorted; never in events, as a value can
  hold a secret). `OSC7577_TOKEN`, `TERM`, `TERM_PROGRAM`,
  `TERM_PROGRAM_VERSION`, `COLORTERM`, `PWD` and every name starting with
  `REX_` are the server's own and can't be kept.
- **Detect rules** (`detect = true`, Rex's API revision 27) also bring back
  a program that never reports, found as the terminal's foreground
  program. Its command line must be the rule's command word for word, with
  only listed flags before, between or after the words (a rule without
  `flags` allows none, and `-p2200` or `-Av` aren't read as listed
  flags); it comes back under the rule's name for the program, with the
  flags in the order typed, less those dropped. `rex.match.any` (one
  argument, not empty, not starting with `-`) works only here, and so
  does `run = { "npm", "run", "dev" }`: fixed words to start instead of
  the command line (for a program that renames itself; trailing empty
  arguments are ignored). In a detect rule `rex.match.under(dir)` also
  takes a path relative to the program's directory. A runner with
  `rex.match.any`, such as `{ "npx", rex.match.any }`, runs anything after
  a restart: write out the words you mean. Only the command line comes
  back, never `env X=1` or a program under `sudo`.
- **Changes** to a rule (`.dir`, `.command`, `.detect`, `.run`, `.except`,
  `.env`, `.env.<NAME>`, `.flags.<flag>`) and whole rules apply in order;
  `"keep"` or `"drop"` alone on a flag changes only whether it comes back,
  not how many values it takes. A mistake leaves the rule out, with a warning at
  its line; `resume.defaults = false` leaves out every built-in rule,
  changed or not, but not one set in full. Other `rex.set` keys are
  Rex's; atlantis warns and ignores them.
- **What is checked**, while the program runs: the command matches a rule;
  the process that reported is the program the command starts (`claude`,
  `/path/to/claude`, `node /path/to/claude`, a script under its
  interpreter, past Python's options such as `python3 -I script`); only shells stand between it and the terminal's first
  process (not a sandbox); every flag it was started with is listed, with
  the right values; its first plain argument isn't in `except`; and its
  directory is allowed. The command a restart
  runs is the reported command part and then **the flags the rule keeps
  from the process's own command line**: nothing else the program said.
  At the restart, the rules then in force must trust the saved command
  again (links followed, for `dir` and `rex.match.under`). A record no
  rule trusts when the server stops isn't saved.
- `program_resume_records` gives each record's `trusted` and `rule`, or
  `untrusted_reason` (`no_rule`, `program_differs`, `wrapped`, `extra_argument`,
  `flag_not_listed`, `flag_value`, `word_excepted`, `flags_differ`, `dir_not_allowed`,
  `launch_unreadable`, `config_incomplete`). A trusted record's `command`
  is what a restart runs, built from the rule (what the report has after
  the part the rule names doesn't count), and `reported_command` the
  report's, when it differs.
  `atlantis config check` lists the rules in force, what the file changed,
  and those not in force. If the file has never loaded, nothing is
  trusted until it does.

Claude Code doesn't report for itself. `atlantis skill setup` installs a
`SessionStart` hook (`atlantis skill hook`) that reports `claude --resume
<session> <flags>` for it, signed with the terminal's token: in atlantis's
terminals, Rex's, and PuddleJumper's local tabs. Rex's own hook (`rex
skill setup`) works with atlantis too.

## Methods

- `client.keymap {actions?, defaults?, overrides?, server_actions?}` →
  `{bindings, modes, actions, diagnostics, config {hash, generation, path,
  exists, instance_id}}`. Layers apply in order: the client's `defaults`,
  the configuration, the client's `overrides`; each layer's removals drop
  earlier bindings, and later bindings come first (clients take the first
  match). `actions` lists the configuration's actions (kind `lua`; a
  category of `Actions` unless the configuration names one) and the block
  actions (kind `block`), unless `server_actions` is `configured` or `none`.
  As in Rex, the block actions are every method of every block type, in name
  order: Clear Terminal and Reset Terminal have a title and the `Pane`
  category, for a palette; the rest are API methods, listed with their
  description and `args` schema and no title. A client that declares its
  `actions` is warned of configuration bindings to actions nobody has.
- `client.action {action, origin?, args?, session_id?, block_id?}` →
  `{result?, client_actions, ordered_after?}`. `ordered_after` is the id of
  the same client's previous `client.action` or `client.key` request,
  whatever became of it (as Rex 1.0.2 answers; absent for its first). Runs a configured action, or a block action on the block
  (default: the session's focused one): its `args` are checked against the
  method's schema, and a block of another type is a `conflict`. A client's
  actions run in order, apart from its other requests, so it can answer
  prompts meanwhile. A Lua error is `internal` (its message names the file,
  `init.lua:3: …`); an unknown action `not_found`, in Rex's words (`the
  configuration file defines no action "x"`, or for a dotted name which
  block type it isn't). `origin` is key, palette or api (anything else counts as
  api; `script` is refused). `client_actions`: what it queued with
  `rex.client.queue`, for the caller to perform, as Rex gives it. For a
  command line (client kind `cli`), prompts go to every app connected
  (the first answer counts) and `rex.perform` fails.
- `client.perform {action, args?, client_id?, origin?, session_id?,
  block_id?, timeout_ms?}` → `{performed_by, result?}`. Without
  `client_id`, the most recently active other client that declared its
  actions. 30 s by default, at most 3660 s. An action the target didn't
  declare is `not_supported`.
- `client.reply {call_id, result | error {code, message}}` answers
  `client_perform_requested` and `client_prompt_requested`.
- `server.config_reload` → `{config, generation, hash, diagnostics}`;
  every client gets `keymap_changed {hash, generation}`. A failed load
  changes the hash too, so clients fetch the keymap and see why.
- `hosts.list` → `{hosts: [{id, label, endpoints, source: config | api}]}`;
  `hosts.put {host {id?, label, endpoints}}`, `hosts.remove {id}`. Saved
  hosts live in `<state-dir>/hosts.json` and override a configured host
  with the same id; removing a configured host hides it. Changes send
  `hosts_changed {hash}`.
