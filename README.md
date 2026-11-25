# atlantis

A [Rex](https://superlogical.com) terminal-multiplexer server in Go, the server
side of [PuddleJumper](https://github.com/undefinedopcode/puddlejumper).

It follows the Rex client protocol as the public docs, rexia and tuxosaurus
show it, so it can be checked against Rex itself.

## Status

- `internal/model`: sessions, windows, tiled and floating layers, layout trees,
  views, and the server-side operations (splits, layers, moves, swaps, zoom,
  focus and directional/next/previous navigation). Tested.
- Next: the control channel (`/api/control`, `rex.control.v1`), PTY blocks,
  the terminal data stream (`rex.data.terminal.v1`) with Ghostty snapshots
  via libghostty-vt, and identity (Unix peer credentials, Tailscale).
