# atlantis

A [Rex](https://superlogical.com) terminal-multiplexer server in Go, the
server side of [PuddleJumper](https://github.com/undefinedopcode/puddlejumper).
It follows the Rex protocol as Superlogical's docs, rexia and tuxosaurus
show it, so it can be checked against Rex itself.

## Build

```sh
scripts/build.sh          # bin/atlantis
eval "$(scripts/build.sh env)"; go test -race ./...
```

Terminals are kept in libghostty-vt (the snapshots clients start from), built
from a pinned Ghostty revision with Zig 0.16.0 into `.build/` and linked
statically. Zig is needed only the first time.

## Run

```sh
bin/atlantis                        # 127.0.0.1:51433 and a Unix socket
bin/atlantis --listen 127.0.0.1:51499 --socket ""
```

See [docs/protocol.md](docs/protocol.md) for what it implements and
[docs/identity.md](docs/identity.md) for who may connect.

## Layout

- `internal/model`: sessions, windows, tiled and floating layers, layout
  trees, views, and the layout and navigation operations. No I/O.
- `internal/term`: a program on a PTY feeding a Ghostty terminal; streams
  that start from a snapshot and resume; input encoding; themes.
- `internal/server`: the control and data channels, dispatch and events.
- `internal/identity`: who is calling.
- `internal/tailnet`: the server's own Tailscale node, and who it admits.
- `internal/config`: the Lua configuration (init.lua), keymap merging.

## Status

PuddleJumper's live client test passes against it (204 checks). It covers
the control and data channels, server-side navigation, program status,
byte streams, keymaps and actions from Rex's `init.lua` (docs/config.md),
Tailscale and ssh access (docs/identity.md), and sessions kept across
restarts (docs/protocol.md). Programs don't survive a restart; their
sessions, layouts, directories and scrollback do.

```sh
bin/atlantis --tailscale --tailscale-hostname harbour   # then log in at the URL logged
ln -s ~/projects/atlantis/bin/atlantis ~/.local/bin/rex  # Rex clients' ssh:// reach it
```
