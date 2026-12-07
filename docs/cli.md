# The command line

`atlantis` with a command is a client of a running server, as `rex` is:

```sh
atlantis ls                       # the sessions
atlantis new work                 # a session "work", a shell in it
atlantis new logs -c /var/log -- tail -f syslog
atlantis session rename 2 builds
atlantis kill builds
atlantis server status
atlantis server stop --discard    # stop, and keep no sessions for next time
atlantis config check             # before reloading init.lua
atlantis config reload
```

On the server's own host the commands reach it by its Unix socket, so they
may do what only local callers may (stop it, reload its configuration).
If no server is running there, one is started for commands that make or
list sessions (`--autostart=false` to not), with only the socket, no TCP
listener; its log is `<state>/server.log`.

`atlantis serve` (or `server run`, or no command) runs the server itself.
A word that is no command is refused (`Error: unknown command "pickle" for
"atlantis"`, exit 1), as are words after serve's flags: nothing is started.
A server binds its socket and port before it restores sessions, so one
already running stops a second before it starts any program.

## Global flags

Anywhere on the line, before or after the command's own arguments:

| | |
|---|---|
| `-S`, `--server SERVER` | `unix:///path` or `/path`; `ws://host:port`, `wss://host` (Tailscale's https), `host:port`; `ssh://[user@]host[:port][/socket]` (see [ssh](identity.md#ssh)). Default: `$REX_SERVER`, the server of the terminal it runs in (atlantis and Rex set it), else this host's socket; for `server start`, `stop`, `status` and `logs`, this host's socket |
| `--timeout DURATION` | connecting, and each request (10s) |
| `--autostart` | start a local server if none is running (true) |
| `-v` | say more |

`--` ends the flags: what follows is a command to run.

## Names

Sessions, windows, blocks and clients are found by the server's rules
(`target.resolve`, as every client has them; docs/protocol.md), best
first: a whole id (`block:…`, or without its `block:`), a label in any
case, a window's position (1 is the first tab), then 4 to 32 hex digits
of an id, its start (as the lists show ids) or its end. A name that fits
more than one is refused, with what it could be. Only if the server
finds nothing does the command line also try a session's or block's
position in its list, and a client's app name. (Against a server
without `target.resolve`, those rules and exact labels alone.)

## Sessions

A SESSION is named as above. Left out, it is the session the command runs
in (`$REX_SESSION`, set in every shell atlantis starts), else the only one
there is.

| | |
|---|---|
| `ls` | `ID LABEL WINDOWS BLOCKS CLIENTS`; `-q` ids only, `--short=false` whole ids, `--json`. CLIENTS counts apps attached, not command lines |
| `new [LABEL] [-- COMMAND...]` | `-c`, `--cwd DIR` (default: here, when the server is local; else home), `--shell SHELL` (`none`: run COMMAND itself, else the shell runs it), `--keep-open` (keep the block when its program ends), `--env NAME=VALUE` or `--env NAME` (copied from here; not set here: taken out there; repeatable, saved with the terminal, so not for secrets; also for `window new`, `run` and `split`), `--window LABEL`, `--json` |
| `kill SESSION...` | ends them and their programs |
| `session inspect [SESSION]` | its windows, blocks and attached clients; `--json` has the whole view |
| `session rename [SESSION] LABEL` | |
| `session move [SESSION] (--before S \| --after S \| --index N)` | reorders; an index past the end is last |

`session new`, `session ls` and `session kill` are `new`, `ls` and `kill`.

A session made without a LABEL is named as Rex names one, but with an animal
(`brisk-otter`); no two live sessions get the same name.

## Windows

A WINDOW is named as above, in the session `-s` names (else as above). Left
out: the window the command runs in, else the active one.

| | |
|---|---|
| `window ls` | `# ID LABEL BLOCKS`, the active one marked; `-A` every session's; `-q`, `--short=false`, `--json` |
| `window new [LABEL] [-- COMMAND...]` | as `new`'s flags, and `--focus=false` to leave the active window be |
| `window inspect [WINDOW]` | its blocks, focused and zoomed; `--json` |
| `window focus WINDOW\|next\|prev` | `--wrap=false`: next and prev stop at the ends |
| `window rename [WINDOW] LABEL` | |
| `window close WINDOW...` | closing a session's last window ends the session |
| `window move [WINDOW] (--before W \| --after W \| --index N)` | reorders tabs. (Not yet: `--to SESSION`) |

## Terminals

`-b BLOCK` (an id or label; with no `-s`, looked for in every session),
`-w WINDOW` and `-s SESSION` choose the terminal. Left out: the one the
command runs in (`$REX_BLOCK`), else the active window's focused one.

| | |
|---|---|
| `capture` | the screen and scrollback; `--format text\|html\|vt` (vt: with its colours, as escapes), `--trim` (no trailing blanks), `--unwrap` (wrapped lines joined) |
| `send [TEXT...]` | types the text (no Enter unless it has a newline); without TEXT, standard input |
| `send-key KEY...` | presses keys, spelled as in a keymap: `ctrl+c`, `enter`, `esc`, `shift+tab`, `f5`, `pageup`, `a`, `A`, `!`, `space`. Each is pressed and released; `--action press\|release\|repeat` sends only that. Encoded as the program asked (cursor key modes, the kitty keyboard protocol); printable keys are a US layout's |

`block capture|send|send-key` are the same.

| | |
|---|---|
| `run [flags] -- COMMAND...` | the command in a new terminal, in a new window (`--split DIR`: beside a block). `--label`, `--cwd`, `--keep-open` (the terminal stays when the program ends, so its output can be read), `--focus=false` (leave focus alone), `--wait` (wait for the program; its exit status is `run`'s). Prints the block's short id |
| `split [flags] [-- COMMAND...]` | a terminal beside a block (`-b`, else the focused one, or `$REX_BLOCK`'s): `--split right` (default), `left`, `above` or `below`; `--ratio PCT` the new one's share (50). A shell if no command. Otherwise as `run` |
| `block ls` | a session's terminals (`-w WINDOW`: a window's; `-A`: every session's); `(here)` is `$REX_BLOCK` |
| `block close BLOCK...` | closes terminals (their programs end); a window left empty closes, a session left empty ends |

## Clients and keymaps

A CLIENT is an id, a label or an app's name.

| | |
|---|---|
| `client ls` | `ID NAME KIND PLATFORM STATE SESSIONS ACTIONS`; `--all` command lines too, and clients lost (kept a while for reconnecting) |
| `client inspect [CLIENT]` | its sessions and the actions it declared (CLIENT, else `-C`) |
| `actions` | the server's: its configuration's (`lua`) and the terminal's (`block`), with their keys. `-C CLIENT`: that client's |
| `keymap [--request FILE\|-]` | the merged keymap, as a client gets it: `KEYS MODE ACTION ARGS SOURCE`, modes, diagnostics. `--request` sends a client's `client.keymap` request (its actions and default bindings), to see exactly what it gets; exit 1 if the configuration has errors |
| `do ACTION [KEY=VALUE...]` | performs an action, as `rex do`: see below |
| `do SCRIPT.lua\|-e LUA\|- [KEY=VALUE...]` | runs a Lua script here, as `rex do`: see below |
| `open URL\|FILE...` | opens each on an app's computer, as `rex open`: see below |

`do` runs a configured action (a name without a dot, from init.lua) or a
block action or method (`com.superlogical.terminal.reset`) on the server,
and any other name, a client's own (`client.tab.goto`, `pane.split`), on
the client `-C` names, else `$REX_CLIENT`, else the only app connected.
An init.lua action's `rex.client.queue` actions go to that client too, in
order, once it returns; it can ask with `rex.ui.input` or `rex.ui.pick`,
and every app connected shows the question (the first answer counts).
`rex.perform` needs an app as the caller, so from here it fails: queue
instead.

Arguments are `KEY=VALUE` pairs typed by the action's schema (`index=2` is
a number where it says integer, `name=42` a string where it says string),
or `--args JSON` (`@FILE`, `-` for standard input). The session and block
are `-s`/`-b`, else where it runs (`$REX_SESSION`, `$REX_BLOCK`), else the
only session and its focused block; an init.lua action may run with none.
The result is printed: text as it is, anything else as JSON (`--json`:
always). It waits until the action is done; `--timeout` limits that.

```sh
atlantis do dev_layout branch=main
atlantis -C PuddleJumper do client.tab.goto index=2
atlantis do client.web.open url=https://example.com
atlantis do com.superlogical.terminal.reset -s work
```

`atlantis open URL|FILE...` opens links and files on the computer an app
runs on (`client.url.open {url}`, as Rex's), so it can be `$BROWSER` on the
server. A path that names a file here goes as a `file://` URL (a directory
is refused); anything else needs a scheme (`https:`, `mailto:`). The app is
`-C`'s (or `$REX_CLIENT`'s), else the owner of the block it runs in (`-b`,
`$REX_BLOCK`), else the owner of the focused block of the session's window,
else the only app; `-v` says which and why. PuddleJumper opens http, https
and mailto links in its computer's browser or mail app, and copies a file
from a server elsewhere to Downloads before opening it. Unlike Rex, nothing
forwards a port for a `localhost` link: PuddleJumper refuses one from a
server on another computer.

```sh
atlantis open https://example.com/login
atlantis open report.pdf
```

`atlantis-open` (a link to atlantis the packages install, as Rex's
`rex-open`) is `atlantis open`, for programs that take one program name in
`$BROWSER`; `rex-open` is too, where `rex` is a link to atlantis. New
terminals get `BROWSER=atlantis-open`, so sign-in pages and other links
open on the computer you're using, unless the server's environment sets
`BROWSER` or `REX_BROWSER=off`, the server runs on macOS or Windows, or
`atlantis-open` isn't on the server's PATH (link it there for a build
that isn't installed).

A name ending `.lua` or holding a slash is a script, as is `-` (standard
input) or `-e LUA`. It runs here (not on the server), as `rex do` runs one:
top to bottom, with Rex's Lua API (docs/config.md has the functions
init.lua has, and `rex.session_id`, `rex.block_id`, `rex.args`, `rex.on`,
`rex.wait`, `rex.sleep`, `rex.after`, `rex.every`, `rex.stop`,
`rex.invoke`). Its arguments are typed by how they're written (`n=2` a
number, `on=true` a boolean, else a string), or `--args JSON`; what it
returns is printed as JSON (`--json` indented), an error as `Error: …` with
exit 1, `rex.stop(n)` exits n. It acts on `-s`/`-b`'s session and block,
else the ones it runs in. A script with handlers or timers keeps running
(`listening: …` on standard error) until `rex.stop`, `--for DURATION`, its
session ending, or Ctrl-C; handlers hear that session's events, or every
session's and the server's with `--all`. An error in a handler or timer is
printed and the script goes on (`--fail-fast`: exit 1). `rex.client.queue`
performs on the app (as for actions, `-C` picks it) straight away;
`rex.ui` can't ask from a script; `io.popen` and `os.execute` are gone (use
`rex.exec`). Errors and warnings about the script itself (an action
`rex.action` refuses, an option `rex.exec` doesn't know) are printed to
standard error when it ends, as `rex do` prints them; they don't change
its exit status. `rex.invoke` runs the script's own actions (nested up to
16 deep), else asks the server, and returns the result and `nil`, or
`nil` and the reason in the server's words.

```sh
atlantis do ./layout.lua -s build
atlantis do -e 'return rex.call("session.list")'
atlantis do events.lua --all -C PuddleJumper   # handlers, until Ctrl-C
```

## Events, waiting, the API

| | |
|---|---|
| `events` | what happens on the server, a line each, until interrupted: sessions made, renamed, moved and ended, keymaps and hosts changed, Tailscale. `-s SESSION` adds that session's (its views, blocks, terminals' titles, directories, bells, exits); `--all` every session's, and clients joining, changing and leaving. `--json`: NDJSON, each event as `rex events --json` prints it, `{"type": …, "payload": …}`. Exit 1 if the server goes |
| `wait TARGET` | until a block's program ends (`wait`'s status is the program's; 1 if the block closed first), or a window or session goes (0). TARGET is an id (`block:…`, or a unique part), label or position; ambiguous ones are refused. `-s SESSION` narrows it, `--for DURATION` gives up (exit 1), `--json` says how it ended |
| `api call METHOD [ARGS]` | any control method. ARGS is a JSON object, `@FILE` or `-` (standard input). `-s SESSION` adds `session_id` and attaches first, as session methods need. The answer as JSON (indented on a terminal); an error as `{"error": …}` on standard error, exit 1 |
| `api list` | every method, terminal methods too, from the server's catalogue (`help.all`); `-q` names only |
| `api describe METHOD` | a method's description and input and output schemas (`format` finds `com.superlogical.terminal.format`) |

## Shell completion

`atlantis completion bash|zsh|fish` prints a completion script, as Rex's
`rex completion` does:

```sh
source <(atlantis completion bash)                                  # bash (or into a bash-completion directory)
atlantis completion zsh > "${fpath[1]}/_atlantis"                   # zsh (or source <(…) for one shell)
atlantis completion fish > ~/.config/fish/completions/atlantis.fish # fish
```

It completes commands and subcommands, each command's flags (from its own
flag set), fixed flag values (`--split`, `--format`, `--agent`, …), files
for paths, the command after `--`, API methods for `api call|describe`, and
names: sessions, windows, blocks and clients come from the server's
`target.complete`, so they are names `target.resolve` takes (labels, window
positions, short ids; whole ids after `session:`, `block:`, …), scoped by
the `-s`/`-w` already typed. A label more than one target has isn't offered.
The scripts run `atlantis __complete WORD…`; without a server, names just
aren't completed (it never starts one). PowerShell and Nushell, which Rex
also has, aren't done.

## Coding agents

`atlantis skill setup` gives coding agents a guide (a skill) to these
commands: how to open terminals beside their own, start a server and wait
until it is ready, run tests and read their output, type into a REPL, and
what not to touch. `skill show` prints it.

| Agent | Skill | Hook |
|---|---|---|
| Claude Code | `~/.claude/skills/atlantis` (follows `CLAUDE_CONFIG_DIR`) | a `SessionStart` hook in `~/.claude/settings.json`: `atlantis skill hook`, which in an atlantis terminal tells the agent its session and block, and in any terminal that gives out an `OSC7577_TOKEN` reports how to resume the session (docs/config.md, Resume rules) |
| Codex, OpenCode, Pi | `~/.agents/skills/atlantis` | none |

`setup` installs for the agents it finds (`--agent NAME`, repeatable, to
choose); `--project` installs in the current repository's `.claude` and
`.agents` instead. It keeps the rest of `settings.json` as it was, leaves an
`atlantis` skill it didn't install alone unless `--force`, and is safe to run
again. `--session-naming` adds a rule: agents name their session after their
task (kept on later runs unless given again). `--dry-run` says what it
would do. `skill status` shows each agent's skill and hook (current,
outdated, missing, foreign); `skill remove` takes out what setup put in.
The hook names the binary by its path: after moving it, run setup again.
In any terminal, the hook also keeps Claude Code's resume command for that
terminal in `<state>/claude-sessions/` (the latest session started there),
which `import tmux` uses.

## Importing from tmux

`import tmux [SESSION] [-L NAME | --tmux-socket PATH] [--label L] [--kill]`
rebuilds a tmux session (the only one, or SESSION) as a new session: its
windows in order, the active one active, the same splits in the same
proportions (tmux's many-way splits become nested two-way ones), each pane
in its working directory. Both of tmux's layout formats are read.

Programs can't move: tmux owns them. With the server on this host, each
pane's scrollback (with its colours) is shown again before its shell
starts, and a pane that was running something gets a shell and a note on
standard error. Claude Code is the exception, with `--kill`: when its
session hook kept a record for that pane and the resume rules trust it, the
new shell resumes it (`claude --resume <id>` and its flags) once the tmux
session, and the old claude with it, has ended. Without `--kill` the tmux
session is left alone and nothing is restarted, so nothing runs twice.
`--dry-run` prints the `session.create` request instead. Only the
server's API is used, so it works with Rex's own server too. With the
server elsewhere, only the layout and directories come over.

## The server

| | |
|---|---|
| `server status` | version, pid, uptime, sessions, the configuration (and its error, if it didn't load), Tailscale; `--json` |
| `server stop` | stops it: programs end, sessions are saved for the next start (unless `--restore=false`); programs that said how (OSC 7577, `--program-resume`) start again then |
| `server stop --discard` | and saved sessions are removed; with no server running, removes `<--state-dir>/sessions.json` |
| `server stop --if-idle` | only with no sessions and no other clients (command lines aside); exit 1 otherwise |
| `server run [flags]` | `atlantis serve`, in the foreground |
| `server start [flags]` | `atlantis serve [flags]` in the background (its own session, so closing the terminal doesn't stop it), unless one is answering on the socket already (exit 0 either way; its configuration stands). Its log is `<state>/server.log`, moved to `server.log.1` first when over `--log-max-size` (50MiB) |
| `server logs` | that log: the last `-n` lines (200), `--all`, `-f` to follow |
| `server install [--user] [-- flags]` | start the server on its own, as Rex's does: at boot, and running while you're logged out; with `--user`, when you log in, until you log out. Below for each platform. Each change is printed first; `--dry-run` only prints them, `--json` reports them |
| `server uninstall` | undo it (`--user` accepted): the server stops, except one a Windows sign-in entry started |
| `version` | this program's and the server's |

`server install` takes the server's flags after `--` (Windows PowerShell
drops a `--`, so any flag that isn't install's own is the server's too).
They're checked as `serve` would, kept in `<state>/install.json`, and used
again when it runs again without them; `--` alone clears them. `--socket`
isn't taken: commands look for the server at its default one. A server
already running is stopped if it's idle, so the installed one takes over
now; one with sessions or clients keeps running, and the installed one
starts next time. `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_RUNTIME_DIR`
and `REX_CONFIG`, when set, are given to the installed server too.

- **Linux** (systemd): `~/.config/systemd/user/atlantis.service`, enabled
  (`KillMode=mixed`: the server saves its sessions before its programs
  end; restarted after a failure, not after `server stop`), and lingering
  (`loginctl enable-linger USER`) unless `--user`. A unit there that
  atlantis didn't write (a home-manager module's, say) is left alone, and
  install fails. Its log: `journalctl --user -u atlantis`.
- **macOS**: a LaunchAgent, `~/Library/LaunchAgents/com.undefinedopcode.atlantis.plist`,
  loaded with `launchctl bootstrap`: it starts when you log in, with or
  without `--user` (at boot would take a LaunchDaemon, as root). Restarted
  after a failure; its log is `<state>/server.log`.
- **Windows**: a Windows Service, `atlantis-<SID>` ("atlantis (PC\you)"),
  Automatic (Delayed Start), running `atlantis server run [flags]` as your
  account. It needs a terminal started with Run as administrator, and your
  Windows password (or your Microsoft account's; not a PIN), which Windows
  keeps with the service; your account is given the right to log on as a
  service. With `--user`, no administrator: the value "atlantis Server" in
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` runs `atlantis
  server start [flags]` when you sign in. Only one of the two: the service
  replaces the value, and `--user` refuses while the service exists. The
  service's log is `<state>/server.log`. Programs in its terminals run
  without administrator rights, even for an administrator's account.

## The configuration

| | |
|---|---|
| `config check [PATH]` | loads it here as the server would (default `$REX_CONFIG`, else `~/.config/rex/init.lua`) and lists its actions, bindings, resume rules and diagnostics, then checks the accounts file beside it (or `--accounts FILE`) and says who may use your account; exit 1 if either fails to load |
| `config reload` | the server reads its configuration again and clients fetch their keymaps; exit 1 if it fails to load (the previous one stays). Local only |

## Exit status

0 done; 1 failed (or `--if-idle` and not idle, or a configuration that
doesn't load); 2 wrong arguments; 130 interrupted.
