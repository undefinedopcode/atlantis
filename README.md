# atlantis

A [Rex](https://superlogical.com) terminal-multiplexer server in Go, the
server side of [PuddleJumper](https://github.com/undefinedopcode/puddlejumper).
It follows the Rex protocol as Superlogical's docs, rexia and tuxosaurus
show it, so it can be checked against Rex itself.

## Build

```sh
make                      # bin/atlantis (scripts/build.sh)
make test                 # go test -race ./...
make install              # ~/.local/bin/atlantis; PREFIX=/usr/local for another
```

Terminals are kept in libghostty-vt (the snapshots clients start from), built
from a pinned Ghostty revision with Zig 0.17.1 into `.build/` and linked
statically. Zig is needed only when that revision changes.

## Run

```sh
bin/atlantis                        # 127.0.0.1:51433 and a Unix socket
bin/atlantis --listen 127.0.0.1:51499 --socket ""
bin/atlantis --trace trace.log      # every control message, in and out
```

`--trace FILE` (`-` for stderr) writes each control message as a line: the
time, the client, `->` (from it) or `<-` (to it), and the JSON, cut at 4 KB.
It is for seeing what another client, such as Rex's own app, sends and
expects back.

With a command, it is a client of a running server, as `rex` is:

```sh
bin/atlantis ls                     # sessions; new, kill, session rename|move|inspect
bin/atlantis window ls              # window new|inspect|focus|rename|close|move
bin/atlantis capture                # a terminal's text; send, send-key
bin/atlantis client ls              # client inspect, actions, keymap
bin/atlantis do dev_layout          # an action: init.lua's, a block's, -C CLIENT's
bin/atlantis do ./watch.lua --all   # a Lua script, as rex do runs one
bin/atlantis events --all           # wait, api call|list|describe
bin/atlantis split --wait -- make   # run, block ls|close
bin/atlantis skill setup            # the guide for coding agents (Claude Code, ...)
bin/atlantis import tmux work       # a tmux session rebuilt here (--kill: moved)
source <(bin/atlantis completion bash)  # or zsh, fish: names from the server
bin/atlantis server start           # in the background; server logs -f
bin/atlantis server status          # server stop [--discard], config check|reload
bin/atlantis server install         # start it at boot (--user: at login); server uninstall
```

See [docs/protocol.md](docs/protocol.md) for what it implements,
[docs/identity.md](docs/identity.md) for who may connect and
[docs/cli.md](docs/cli.md) for the command line.

## Layout

Packages under `pkg/` are shared with clients (such as a zeropoint port of
PuddleJumper), so they are importable from other modules; `internal/` is
the server's own.

- `pkg/model`: sessions, windows, tiled and floating layers, layout
  trees, views, and the layout and navigation operations. No I/O.
- `pkg/term`: a program on a PTY feeding a Ghostty terminal; streams
  that start from a snapshot and resume; input encoding; themes.
- `pkg/client`: the control protocol from the other end, for the
  command line (`cmd/atlantis/cli*.go`) and other clients.
- `pkg/sshauth`: SSH-key sign-in (SSHSIG challenges).
- `pkg/config`: the Lua configuration (init.lua), keymap merging.
- `pkg/resume`: program resume trust rules.
- `pkg/proc`: process information (cwd, argv, parent) on each OS.
- `pkg/tmuximport`: tmux layouts and sessions.
- `internal/server`: the control and data channels, dispatch and events.
- `internal/identity`: who is calling.
- `internal/tailnet`: the server's own Tailscale node, and who it admits.

## Status

PuddleJumper's live client test passes against it (204 checks). It covers
the control and data channels, server-side navigation, program status,
byte streams, keymaps and actions from Rex's `init.lua` (docs/config.md),
Tailscale and ssh access (docs/identity.md), and sessions kept across
restarts (docs/protocol.md): sessions, layouts, directories and
scrollback, and programs that say how to start them again (Superlogical's
program resume, OSC 7577).

```sh
bin/atlantis --tailscale --tailscale-hostname harbour   # then log in at the URL logged
ln -s ~/projects/atlantis/bin/atlantis ~/.local/bin/rex  # Rex clients' ssh:// reach it
```

### Windows

`GOOS=windows GOARCH=amd64 scripts/build.sh` cross-compiles `bin/atlantis.exe`
(Zig builds libghostty-vt for Windows). Terminals are ConPTY pseudo consoles,
each program in a Job Object; the local socket is the named pipe
`\\.\pipe\atlantis-<SID>`, open to this account only. The shell is Rex's
choice: pwsh, then Windows PowerShell, else `%ComSpec%`.

- The foreground process is the newest descendant of the shell in its job,
  so `process_changed` and pane titles follow programs as they come and go.
  Processes' names, command lines and working directories are read from
  their process parameters.
- PowerShell starts with shell integration (after the profile, keeping its
  prompt): OSC 7 for the location and OSC 133 prompt marks, with the last
  command's status. `ATLANTIS_SHELL_INTEGRATION=0` in the server's
  environment turns it off.
- SSH sign-in uses Windows OpenSSH's agent (`\\.\pipe\openssh-ssh-agent`)
  when `SSH_AUTH_SOCK` isn't set.
- `server start` from an SSH session leaves the session's job, so the
  server keeps running when it closes. `server install` makes a Windows
  Service (from boot), or with `--user` a sign-in entry (docs/cli.md).
- Programs run without administrator rights, as after a normal sign-in,
  even when the server has them (a service run as an administrator, or a
  server started elevated or over ssh): Administrators for deny only, a
  standard user's privileges, medium integrity.
- `input_mode` reads the pseudo console's input mode (through a helper
  attached to it: ConPTY doesn't show it).
- Not yet: the Claude Code resume hook.
