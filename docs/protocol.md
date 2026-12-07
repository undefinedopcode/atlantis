# atlantis and the Rex protocol

What atlantis implements, and where it had to choose. The sources, in order
of authority:

1. Superlogical's public Rex docs (API reference, Events, Remote Access).
2. rexia's client, as reconstructed in "Rex Client Protocol, as rexia
   implements it" (hackrdotsh/rexia @ 81c32861). rexia is tested live
   against Rex, so where it reads a field, Rex sends it.
3. tuxosaurus (wesleygrimes/tuxosaurus), a working Go server, about a month
   old now.
4. PuddleJumper's live client test (`test-rexsession`, 204 checks), which
   atlantis passes, release and ASan builds alike.

## Transport

| Channel | Path | Subprotocol | Frames |
|---|---|---|---|
| control | `/api/control` | `rex.control.v1` | JSON text, one object each |
| data | `/api/data` | `rex.data.terminal.v1` | binary |

Requests with an `Origin` header are refused (403): Rex clients send none,
and browsers always do.

## Control channel

- **HELLO → WELCOME.** atlantis speaks API revisions 8–32. It answers
  `min(client api_revision, 32)`; a client naming none gets 32. With no
  overlap it sends `{"type":"error",…}` and closes. WELCOME carries
  `api_revision`, `api_server_revision`, `api_min_revision`, `server{name,
  version, host_id, instance_id}`, `limits.max_message_bytes` and
  `client{id, reconnect_token, resumed?}`.
- **Methods by revision.** A method newer than the connection's
  revision is refused with `revision_too_low` before its arguments are
  looked at, as Rex does: `modes` (3), `blob_read` (6),
  `session.set_layer_state` (9), the terminal's `upload_begin` (11) and
  `download_begin` (13), `ports` (15), `focus_history.reverse` (19),
  `client.undo_close` (20), `session.transfer_window` (22), the fs
  block's methods (23) and `program_resume_records` (24).
- **Revisions in the status.** `server.status`, and so the `server_status`
  in a `session.bootstrap` reply, carry `api_revision` and
  `api_min_revision` too (API revision 2). Rex's app reads them from a
  bootstrap and takes a server without them for revision 0: reconnecting
  to a session, it called atlantis incompatible.
- **What Rex's app uses** (from tracing it): `session.new_split` answers
  `anchor_id` (revision 1; `anchor_block_id` is still accepted in
  requests), `session.own_block` takes `mode` `take` or `request` (request:
  only blocks with no connected owner), and the terminal's `ports` method
  (revision 15; see Ports below).
- **Reconnect.** The client's identity is kept for 60 s after it drops. A
  HELLO with that `reconnect_token`, from the same principal, gets the same
  client id (`resumed: true`) and its attachments.
- **Errors** are `{code, message, status}`, `status` being the HTTP
  status Rex pairs with the code (`bad_request` 400, `not_found` 404,
  `conflict` 409, …).
- **Requests** are handled in order per connection. A response's `seq` is
  the last event queued to that client before the request started, so a
  snapshot in a reply (bootstrap, list, view, attach) covers every event up
  to it (rexia's event floors).
- **Events** are numbered per connection. Server-wide ones (`session_created`,
  `session_destroyed`, `session_moved`) go to clients that bootstrapped or
  called `attach_all`. Session events, wrapped in `session_event`, go to
  clients attached to that session, or to every session with
  `event_scope:"all"`.
- **An event too large to send** (its message over `max_message_bytes`) is
  `event_dropped {event_type, size, session_id?, block_id?, creator_name?,
  block_event_name?}` in its place, with its `seq`, and the connection
  stays open (revision 18, as Rex). `event_type` is the type inside a
  `session_event`; the block's fields are a `block_event`'s. A client below
  revision 18 gets nothing in its place. The requests that go to a single
  client, `client_perform_requested` and the like, are never dropped: the
  call that would send one fails with `too_large`.

### Session events

As Rex sends them (probed on Rex 0.1.0-snapshot.2705). The server works
out what a change did to the session's windows and blocks, and tells it
before the change's `session_view_changed`: `block_created` for each new
block, in layout order, each followed by `block_owner_changed` (`create`)
when its creator owns it; then `window_closed`, `window_created {window_id,
label}`, `window_label_changed {window_id, label}` (a new label only), and
`active_window_changed {window_id}` (no `window_id` when no window is
active). `block_closed` follows the view change, except for `close_layer`,
whose blocks close before it. `session.new_block` sends `block_created`
with no view change. A block held for an undo stays announced: the undo
sends `window_created` for its window but no `block_created`.

- `client_connected {client_id, principal, connected_at}` when a client
  attaches (`session.attach`, `bootstrap`; a command line too), to
  everyone listening to the session, the client included.
- `client_disconnected {client_id, principal}` when it detaches, when a
  command line's connection ends, when a client whose connection dropped
  is gone for good, and for each client attached to a session being
  destroyed. The client that detaches doesn't hear it.
- `client_connection_changed {client_id, principal, connection_state,
  connection_lost_at?}`: an attached client's connection is `lost`, or
  `connected` again when it resumes, in each session it is attached to.
- `session.destroy`: `client_disconnected` for each client attached, the
  view change for its windows going (if it had any), `block_closed` for
  each block, then `session_destroyed`.
- `block_owner_changed {block_id, owner?, previous?, reason}`: `create`,
  `take`, `request`, `disown`, `disconnect` (a detach, or a command line's
  end), `lost` (the owner's connection dropped), `restore` (it came back).
  The caller undoing a close takes its blocks back (`take`, no previous
  owner), after the view change that puts them back.
- `creator_changed` is never sent: atlantis's kinds of block don't change
  while it runs.

### Methods

Sessions: `session.bootstrap`, `attach_all`, `list`, `create`, `attach`,
`detach`, `view`, `destroy`, `move`, `set_label`, `list_blocks`,
`describe_block`, `list_clients`.

Layout: `new_window`, `close_window`, `focus_window`, `set_window_label`,
`move_window`, `new_split`, `new_block` (a detached block, for `move_block` to place), `new_layer`, `float_block`,
`detach_block`, `close_layer`, `raise_layer`, `lower_layer`, `resize_layer`,
`set_layer_state`, `resize_pane`, `swap_blocks`, `move_block`, `zoom_block`,
`focus_block`, `set_block_label`, `own_block`, `disown_block` (see Block
owners below), `transfer_window`
(a window, its programs running, into another session: closed in the one
it left, `window_closed` and its view change and then `block_closed`;
then created in the other, `block_created` and `window_created`; streams
through the old session end, 4000).

**Idempotency keys** (revision 26, as Rex). `session.create`,
`new_window`, `new_split`, `new_layer` and `new_block` take an optional
`idempotency_key`, a string of at most 128 bytes (longer, or not a string:
`bad_request`; empty or null: none). A success is remembered per principal
and per method, so another connection of the same user shares it; a call
with the same key creates nothing and gets the first response, whatever
the rest of its request says, even when what it made has gone since. A
failure isn't remembered. Keys live in memory for 10 minutes (4096 at
most) and a restart forgets them. Below revision 26 the member is ignored.

**Undoing closes** (revision 20). `block.close`, `session.close_window` and
`session.destroy` take `undoable`. From a client attached to the session,
the close is held for a minute: the pane or window leaves the view and its
streams end (4000), but its programs run on, and `block_closed` comes only
when it is freed: when the minute runs out, the client detaches from the
session or is gone for good, the session closes, or the client has more
than 32 closes held. A destroyed session is hidden the same way: it is
destroyed to every client, and comes back, unattached and unowned, at its
place in the list. `client.undo_close` puts back the caller's newest held
close, as it was (the same IDs; a pane whose place has gone, in a new
window), focused, and owned by the caller; with nothing left, `not_found`.
A session whose only blocks are held stays, emptied, until they are undone
or freed.

**Focus history** (revision 19). After each session method a client calls,
and `block.close`, the session's focused block becomes the newest in its
history (64 blocks, each once, lost on restart). `focus_history.reverse`
goes back to the newest earlier block the request allows (`session_id`,
`window_id`, `not_session_id`, `not_window_id`), skipping closed ones, and
answers `{reversed, cursor, session_id, window_id, block_id}`; `cursor`
continues a walk. Rex keeps a history per principal and none for an
anonymous one; atlantis gives an anonymous client (one on a plain TCP
listener) a history of its own.

Navigation, done on the server: `focus_direction` (left/right/up/down by
geometry: the nearest block past that edge that overlaps the focused one
across, then the most overlap, then the nearest centre; no wrapping),
`focus_next_pane` / `focus_previous_pane` (layout order: the tiled layer,
then floating layers bottom to top), `focus_next_window` /
`focus_previous_window`. `wrap` defaults to true. A zoomed window shows one
block, so pane navigation stays put.

**Two zooms** (revision 21). A window can zoom a tiled block and a floating
one at once. The tiled zoom covers the window behind the floating layers
(`tiled_zoomed_block_id`) and lasts while focus visits them, popups open and
close, or the block moves within the tiled layer. It ends when another tiled
block gets focus or the block leaves the tiled layer. A floating zoom covers
everything and ends when its block loses focus. `zoomed_block_id` is the
focused block when it is zoomed. `zoom_block` changes the zoom of its
target's layer. A client before revision 21 gets no `tiled_zoomed_block_id`,
so it sees a tiled zoom only while that block has focus.

Blocks: `block.close`, `block.event` (key, paste, mouse, wheel, focus),
`block.method`, `client.key`, `data.connect`, and
`com.superlogical.terminal.*`: `resize`, `size`, `write`, `title`, `pwd`,
`process`, `format`, `blob_read`, `modes`, `input_mode`, `set_theme`,
`clear`, `reset`, `program_status`, `program_resume_records` (and
`program_resume`, atlantis's older form), `list_dir`, `clipboard_read`.

- `clear`, as Rex's (probed on Rex 0.1.0-snapshot.2705): on the
  alternate screen, nothing. With the cursor at a shell prompt (OSC 133
  marks a prompt, and no command has started since), the screen and its
  history are erased and a form feed (^L) is typed, so the shell draws its
  prompt again at the top. Otherwise the lines above the cursor are
  deleted, so its line and the cursor move to the top, and the history is
  erased. Clients see what the program would have written: `CSI 2 J`,
  `CSI 3 J`, or `ESC 7`, `CSI H`, `CSI n M`, `ESC 8`, `CSI n A`, `CSI 3 J`.
- `format {format?, trim?, unwrap?, extra_*?, max_bytes?}`: `format` is
  `text` (the default; `plain` is taken too), `html` or `vt`; the
  `extra_*` flags (vt only) add state beside the screen: `charsets`,
  `cursor`, `hyperlink`, `keyboard`, `kitty_keyboard`, `modes`, `palette`,
  `protection`, `pwd`, `scrolling_region`, `style`, `tabstops`. Without
  `max_bytes` the reply is `{content}`, or `too_large` past 960 KiB
  escaped. With it (at most 960 KiB), `{content, total, eof: true}` if it
  all fits, else `{content, id, total}`: the first part, whole
  characters, and an id for the rest.
- `blob_read {id?, offset?, max_bytes?}` reads a kept result (the newest
  without `id`) as `clipboard_read` reads a copy: `{id, data, total, eof}`.
  The last eight are kept, about five minutes each, 64 MiB in all.
- `modes`: `{screen, modes:[{name, number, ansi?, set, default?}]}`,
  `screen` being `primary` or `alternate`; every mode libghostty tracks,
  named as Ghostty names them, ANSI modes first.
- `input_mode`: `{echo, canonical, signals}`, the PTY's line discipline as
  the program has set it (`echo` off while a password is read). On
  Windows, the pseudo console's input mode (`LINE_INPUT`, `ECHO_INPUT`
  with it, `PROCESSED_INPUT`), read by a helper process that attaches to
  the block's console (`atlantis _console-mode PID`), so about 0.1-0.4 s.

Server and client: `server.version`, `server.status`, `server.whoami`,
`server.tailscale.*` (see identity.md), `client.keymap`, `client.action`,
`client.perform`, `client.reply`, `hosts.*`, `server.config_reload` (see
config.md),
`client.set_label`, `client.set_script`, `client.list`, `client.inspect`, `client.undo_close`,
`focus_history.reverse`, `block_creator.list`,
`help.all`, `session.help` (the same catalogue, for an attached session).

A client's actions in `client.keymap` may declare `args`, a JSON schema
(an object's `properties`, `required`, `additionalProperties`).
`client.perform` checks the arguments against it before asking the client,
as Rex does, with Rex's messages (`arguments for "client.tab.goto": "index"
must be integer, not string`); `client.list` shows it.

Error codes: `bad_request`, `not_found`, `session_not_found`, `conflict` (not
attached), `method_not_found`, `not_supported`, `resource_exhausted`,
`internal`.

## Terminal blocks

Flavor `com.superlogical.terminal.shell`. Options: `cwd` (absolute),
`shell`, `command` (array, or a string run with `shell -c`), `size{columns,
rows}`, `exit{on_completion, quick_exit_threshold_ms}`, `initial_input` (text
typed, exactly as given, once the program is ready for input: a prompt, or
its output gone quiet), `env` and `path_prepend` (as Rex's: `env` sets a
variable from a string, or a number's decimal text, and `null` or `false`
takes it out of the server's environment; a name can't be empty or hold
`=`, nor a value a NUL; `path_prepend`'s directories go before `env`'s
PATH, else the server's). The program gets the server's environment with
those changes, then `TERM=xterm-256color`, `COLORTERM=truecolor`, `PWD`
(the directory it starts in), `REX_SESSION`, `REX_BLOCK` and, as Rex
sets them, `REX_SERVER` (the server's local endpoint, `unix:///path`;
not set without `--socket`) and `REX_BIN_DIR` (the directory the
atlantis command is in), so a program reaches the server it runs in
with that server's command, which win;
and, as Rex sets `rex-open`, `BROWSER=atlantis-open` (docs/cli.md, open)
unless `env` sets or takes out `BROWSER`, the server's environment has
one, has `REX_BROWSER=off`, the server runs on macOS or Windows, or
`atlantis-open` isn't on the server's PATH. A restored terminal gets its
`env` again; `path_prepend` isn't kept (nor is it on Rex).

When the program ends, its block closes (and an emptied window, and a
session left with no blocks), unless it failed (non-zero) within the
quick-exit threshold, 250 ms by default: then it stays so the error can be
read, and the client closes it.

Terminal events (`block_event`, creator `com.superlogical.terminal`):
`title_changed`, `pwd_changed`, `bell`, `desktop_notification`,
`size_changed`, `child_exited`, `progress_report`, `program_status_changed`,
`program_status_removed`, `program_resume_changed`, `program_resume_removed`,
`clipboard_written`, `process_changed`, `ports_changed`.

`title_changed` and `pwd_changed` carry `owner {pid, name}`, as Rex's do:
the foreground process as the report arrives (a status record's `owner`
is the same). A process's `name` is its executable's file name
(`python3.14`), or the system's 15-byte name when the path can't be read.
Processes, in `process`, `process_changed` and `ports`, are described as
Rex describes them: `pid`, `user_id`, `user`, `name`, `path`, `argv0` (cut
to 256 bytes; never the other arguments), `cwd`, and:

- `invoked_path`: argv0 (a login shell's `-` taken off), made absolute
  against the process's directory if it names a path, else the first match
  on the process's own `PATH`, and only when it leads to the executable.
- `script`: for python, node, perl and ruby (not shells, not lua), the
  first argument that isn't an option (anything after `--`), made absolute
  against the process's directory without resolving links, if it is a
  file. `-m`, `-c` and options with values (`-X dev`) give none.

**Ports** (revisions 15 and 16). `ports` lists the TCP ports the terminal's
program and its descendants listen on, sorted by port then address, each
`{port, address, protocol: "tcp", first_seen_at, pid}` (`pid`: the first
started of the processes sharing the socket), with `processes`, those
holders described when first seen. `status` is `ok`, `partial` when some
process's descriptors couldn't be read, or `unsupported` (only Linux's
ports are listed, from `/proc`). `ports_changed` carries the whole reply
again whenever the set of ports or their holders changes. As on Rex, a
port opened or closed by a silent program, or by a background job, is told
within about a second: the server looks every second while any terminal
has had output or input in the last 5 minutes or runs a program in the
foreground, else every 5 minutes, and whenever `ports` is called.

`process_changed {generation, foreground, ancestors}` follows Rex's, as
probed on Rex 0.1.0-snapshot.2705. Rex doesn't poll the foreground. It
looks when the program starts, and about 100 ms after output or input. It
sends the event when the process differs from the last one it saw, either
another pid or the same pid after an exec. A program that execs and writes
nothing goes unseen until it writes.

- `generation` counts the terminal's events from 1.
- `foreground` and `ancestors` are described as in the `process` reply.
  `foreground` is null when there is none, as after the program exits (seen
  on the next input).
- `ancestors` is left out for the terminal's own program, when there are
  more than 16, or when one of them has exited.
- The `process` reply has no `generation`, as on Rex.

atlantis's own choice: a `process` call also counts as a look. A client
that was told a pid is in the foreground then hears when it isn't, even if
the program comes and goes between two of the timed looks. Rex misses that
case: a puddle app stopped within ~100 ms of its OSC 6522 hello.

## Program status (OSC 7501)

Following Superlogical's Program Status Protocol (revision 0.4). libghostty
parses the reports and answers the `OSC 7501 ; ?` feature query (a bare
reply: every standard state and kind). atlantis keeps the records:

- One record per id (`""` is the root; `a/b` nests under `a`). A report
  replaces its record completely; an unknown state is ignored.
- `clear` removes the record and everything beneath it; with no id, all.
- Program exit (reason `exit`) and a new shell prompt, OSC 133 A (reason
  `prompt`), drop `working` and `blocked` records; `done`, `error` and `idle`
  stay.
- At most 64 records; the least recently updated is evicted (`evicted`).
- A full reset removes them all (`clear`).
- OSC 9;4 progress stands in for the root record (reason `progress`) until
  the program sends a real report, and again after a full reset. It is
  also relayed as `progress_report {state, progress}`.

A record as clients get it: `{id?, state, kind?, progress?, app?, title?,
msg?, effective_app?, owner?{pid, name}, updated_at}`. `effective_app` is
the record's app or its nearest ancestor's. `owner` is the PTY's foreground
process when atlantis read the report, so it can name a program that has
just replaced the reporter (a shell that exec'd its last command).
`program_status` answers `{records:[…]}`, root first. Events:
`program_status_changed {id, record, reason}` and
`program_status_removed {ids, reason}`.

## Clipboard writes (OSC 52)

What a program copies (OSC 52, decoded by libghostty), for clients to put
on their own clipboards, as tuxosaurus has it:

- `text/plain` only; an empty write stores nothing (and the program is
  told the write is unsupported for other types).
- Each write gets an id (1, 2, … per terminal) and a block event
  `clipboard_written {id, bytes?, text?}`, with the text when it is small
  (48 KiB, escaped).
- The last four are kept, each for a minute, 16 MiB in all, in memory
  only (never in sessions.json).
- `clipboard_read {id?, offset?, max_bytes?}` answers `{id, data, total,
  eof}`: the write (the latest without `id`) from `offset`, whole
  characters that fit `max_bytes` (48 KiB by default, at most 960 KiB)
  once escaped as JSON, always at least one. None kept, or that id gone:
  `not_found`; a negative or fractional number: `bad_request`.

Programs reading the clipboard (OSC 52 `?`) get no answer.

## Kitty graphics

The server's terminal keeps Kitty images (128 MiB a screen, as Rex's
server keeps, where libghostty's default is 10 MB; past it the oldest
go, and a bigger image is refused with ENOMEM), so snapshots carry them
and a client attaching later sees them.
As Rex's server does (Linux server 0.1.0-preview.5), images reach
clients inline whatever way the program sent them (`pkg/term/kitty.go`):

- PNGs (`f=100`) are decoded on the server.
- A command naming a file (`t=f`), a temporary file (`t=t`) or shared
  memory (`t=s`, Linux) is read on the server, honouring `O=` and `S=`,
  and goes on, to the terminal and every stream, as `t=d` chunks of 4096
  bytes with the same keys. Raw pixels not already compressed get `o=z`.
- Files: absolute paths to regular files, nothing under `/proc`, `/sys`
  or `/dev` but `/dev/shm`, at most 32 MiB. A temporary file must be in
  a temporary directory with `tty-graphics-protocol` in its name, and is
  deleted once read; shared memory is unlinked once read.
- One that can't be read never reaches the terminal or clients. The
  program gets kitty's error (`EBADF:Failed to read image data`, the same
  for every failure; `EFBIG`, `EPERM`, or `EINVAL` for an unsupported
  medium), unless `q=2` or it has no image id or number.
- Clients don't answer Kitty commands; the server's terminal does.

## Program resume (OSC 7577)

Following Superlogical's Program Resume Protocol (version 0.5): a program
tells the terminal how to start it again in its current state, and after a
restart (see below) it is. On with `--program-resume` (the default, except
as root).

- Each terminal's first process gets a fresh `OSC7577_TOKEN` (32 random
  characters); one in the server's own environment isn't passed on.
- `ESC ] 7577 ; pid=P:time=T:argv=B64,…[:cwd=B64]:mac=HEX ST` (or
  `clear=1` instead of argv), `mac` the SHA-256 of the body before
  `:mac=`, `:` and the token. libghostty doesn't know it, so atlantis finds
  it in the output itself (up to 64 KiB a report, 1024 arguments).
- Ignored: a bad mac, a time over 60 s from now, an older time than the
  last taken for that pid, a pid not in the terminal's session (its first
  process leads it), the `?` body. Rejected, removing the owner's record:
  anything malformed (keys, values, base64, control characters, a relative
  program or cwd, argv and clear both or neither, an unknown `need`).
  Unknown keys are ignored.
- A record per owner pid; it goes when the owner exits (checked at each
  prompt, OSC 133 A, and whenever records are read), or on `clear`.

`program_resume_records` answers `{records:[{owner:{pid, name}, program,
cwd?, reported_at, chosen?, trusted?, rule?, untrusted_reason?, command,
reported_command?}]}`, newest first. `chosen` marks the newest, the record
a restart resumes if a trust rule trusts it (`trusted`, `rule`; else
`untrusted_reason`). As in Rex since API revision 25, a trusted record's
`command` is the command a restart runs, which the server builds from the
rule: the report's command part, then the flags the rule keeps from the
process's command line. `reported_command` (revision 25 and later) is the
report's, when it differs. From revision 31 a trusted record also has
`env`: the variables its rule keeps from the program's environment, as
`NAME=value` sorted by name, which a restart sets (events leave them out).
The rules are Rex's `resume.trust` settings, in init.lua: docs/config.md.

**Detected programs** (revision 27, as Rex). A program that never reports
can still come back, if a rule with `detect = true` names it
(docs/config.md, Resume rules). Every 250 ms atlantis looks at each
terminal's foreground program (never a background job, never the shell at
its prompt); one a detect rule names gets a record with `source:
"detected"` (listed from revision 27 on), the program under the rule's name
for it (`ssh`, not `/usr/bin/ssh`), `cwd` its directory and `reported_at`
when it was found. A trusted one's `command` is the rule's program, then
its command line's words and the flags the rule keeps, in the order typed
(or the rule's `run`); an untrusted one (`extra_argument`,
`flag_not_listed`, `flag_value`, `wrapped`, `dir_not_allowed`) is never
`chosen`, and its `command` is only the program. A report from the same
process wins. The record goes about 2 s after the program leaves the
foreground or exits (`owner_exited`); one set gives `program_resume_changed`
with `reason: "detected"`, and a reload whose rules no longer name it
removes it at once (`rules_changed`). Saved, it is checked again at the
restore by the same detect rule, and once it runs again it is detected
again, so it comes back after every restart.

`program_resume`, atlantis's own form from before, answers
`{records:[{pid, argv, cwd?, time, first?}]}` (`first`: the owner is the
terminal's first process).
The event is Rex's: `program_resume_changed {records, reason}`, the whole
list without commands (a command can hold a secret), `reason` one of
`report`, `clear`, `rejected`, `detected`, `owner_exited` and `rules_changed` (a reload
changed a record's verdict or the command a restart runs).

When sessions are saved, a terminal's most recent live record goes with it,
with its directory: the record's `cwd`, else the owner's own. Restoring:

- An owner that was the first process (a block started with a command) is
  started again as the block's first process.
- Otherwise a shell starts and, once it is ready (a prompt, OSC 133 A, or
  400 ms quiet after its first output; at most 5 s), atlantis types
  ` atlantis _resume FILE` (leading space: out of history, in shells that
  do that). The helper reads `{argv, cwd}` from FILE (in
  `<state-dir>/resume`, 0600; removed when read), changes directory and
  execs the program, found on the shell's PATH: a foreground job of the
  shell, its arguments never shell source, never shadowed by a function.
- A record's own `cwd` having gone means no resume (said on the
  "restored" line); a resume that fails isn't tried again.

## Block owners

When the clients attached to a session want different sizes or themes for
a terminal, it follows its owner (`size` names it; `block_owner_changed`
when it changes).

- `resize` and `set_theme` reply `{}`. Each is kept as what that client
  wants; it applies at once if the client owns the block or no one does,
  and otherwise when the client becomes the owner. Neither changes the
  owner. A client whose connection drops is forgotten (it leaves `size`'s
  `desired`).
- Programs that ask for colours are answered from the theme in force:
  OSC 10, 11 and 12 (foreground, background, cursor) and OSC 4 (the
  palette). A colour no theme set is still answered: the palette from the
  default (Tomorrow Night), and foreground, background and cursor with
  that palette's own (`#c5c8c6` on `#1d1f21`), so a program that asks
  never waits for an answer that won't come. A program that turned on
  colour-scheme reports (mode 2031) is sent `CSI ? 997 ; 1 n` (dark) or
  `; 2 n` (light) when a theme applied changes the colours, whether or
  not it turns light or dark (Ghostty and kitty report only a turn), so
  a program following them knows to ask again.
- A block a client creates while attached (`new_window`, `new_split`,
  `new_layer`, `new_block`) is its. A new session's first blocks are no
  one's.
- `own_block {block_ids?, mode?}` (every block if none named): `take`
  (the default) makes the caller the owner now; `request` only of blocks
  with no owner, or whose owner's connection has dropped. Either puts the
  caller in the block's line. The new owner's size and theme apply.
- When the owner gives a block up (`disown_block`, which also leaves the
  line), detaches, or loses its connection, the block passes to the most
  recent `take` in its line among clients connected and attached, else the
  most recent `request`, else no one. An owner whose connection dropped
  gets the block back when it reconnects, unless the owner has changed
  since. A block that passes to no one takes the theme a client still
  here asked for last, so a block the CLI made gets the viewer's colours
  once the CLI goes.

## Client scripts (`client.set_script`)

A client can give the server its own Lua: key handlers that run on the
server when that client sends a key, as tuxosaurus has Rex's.

```json
{"scripts": [{"name": "keys.lua", "source": "rex.bind('ctrl+n', function(ctx, key) return true end)"}]}
```

- The scripts run in order in a Lua state of their own: the base, table,
  string and math libraries, without `load`, `dofile`, `require`, `print`
  and the like (unlike init.lua, they don't run with the server's
  permissions). Loading them gets 5 s.
- `rex.bind(key, function)` binds a handler (not in a mode); keys as in
  init.lua, `'a>b'` sequences included. `rex.bind(key, 'action', args?)`
  and `rex.unbind(key, action?)` are ordinary bindings. `rex.call(method,
  payload)`, as the client, works while a handler runs (`client.perform`
  doesn't: it would wait on the client); `rex.log(…)`.
- The reply: `{bindings?, diagnostics?}`, `bindings` being the single keys
  with handlers. A binding of a key there is no such key of is a
  diagnostic; the rest stay. Lua that fails (or takes too long) is
  `bad_request`, and the scripts before stay in use. `[]` or `null`
  removes them; so does the client leaving for good.
- The client's `client.keymap` has the handlers' keys bound to
  `client.key.forward`, a layer after init.lua's: the client sends those
  keys with `client.key` (and `prefix`, the keys of a sequence before).
- On `client.key` (not a release) the handlers for the key, spelled by its
  character (`ctrl+n`) or its code (`ctrl+[KeyN]`), run newest first with
  `(ctx, key)`, ctx being `{client_id, session_id, block_id, origin}`,
  until one returns `true`: then `{handled: true}`, and the terminal never
  sees the key. Otherwise the key goes to the terminal as usual. A handler
  that fails, or runs past 5 s, makes `client.key` `action_failed`.
- Which keys reach handlers is settled when the scripts load: a handler
  bound from a handler hears only keys one was bound to then.
- Handlers run in the connection's request loop, so the client's later
  requests wait for them; other clients don't.

## Data channel

Tickets (16 random bytes, base64url) come from `data.connect` or bundled in
`session.bootstrap`. Each works once, within 60 s, for the principal it was
issued to.

- `01 <ticket:16>` opens a stream: WELCOME is `81 <resume token:16> 00 00 00
  <u32 LE 60000> <u64 LE nonce>`, then a GHOSTSNP snapshot, a `resize`
  marker, a `theme` marker if one is set, and `child_exited` if the program
  has ended, then the live output.
- `02 <token:16> <u64 LE offset>` resumes a dropped stream within 60 s, from
  the same principal, if the offset is still held (the last 8 MiB). It keeps
  the nonce, and sends no new snapshot.
- Rejected: `82 <reason>` (1 unknown or not yours, 2 snapshot failed, 7
  malformed), close 1008.
- The stream closes with **4000** when its block has gone, and with
  **1001** (going away) when the server shuts down: its blocks may come
  back with it (restored), so a client reconnects rather than closing the
  pane.

Metadata is `ESC _ rex1;<nonce>;<json> ESC \`. The 4 bytes at offsets 17–23
of WELCOME are unread by rexia; atlantis follows tuxosaurus and puts the
resume window there in ms.


## Byte streams (`rex.data.bytes.v1`)

Uploads and downloads use `/api/data` with this subprotocol and the same
`01 <ticket>` handshake. WELCOME has the terminal stream's 32-byte layout
(non-zero nonce); a byte stream can't be resumed. A byte-stream ticket
is refused on `rex.data.terminal.v1` and the other way round (`82 07`).

**Upload.** `com.superlogical.terminal.upload_begin {ref, name, size,
batch?, count?, index?}` → `{ticket, expires_in_ms}`. The name must be a
file name (not empty, `.` or `..`; no `/`, `\` or NUL); size at most
16 GiB. The client sends binary messages (atlantis reads up to 64 KiB
each), then an empty one. The file goes to
`$TMPDIR/atlantis-<uid>/uploads/<ref or batch>/<name>` (0600, in 0700
directories; `<stem>-<uuid>.<ext>` on a clash). When every file of the
batch is in, their paths, shell-quoted where needed and separated by
spaces, are pasted into the terminal (bracketed if the program asked),
and each stream closes 1000. If any file fails (wrong size, connection
lost, 2 minutes without a message, the batch unfinished after 10
minutes, a ticket unused), the batch's files are deleted, nothing is
typed, and every stream closes 1011. These are atlantis's answers to the
spec's open question Q8: size must equal the bytes sent, and an early
close fails the batch.

**Download.** `com.superlogical.terminal.download_begin {path, ref,
if_none_match?}` → `{path, name, size, modified_at, version, ticket,
expires_in_ms}`, `path` absolute. If `if_none_match` is the file's
`version` still, the reply has `not_modified: true` and no ticket (a
client's cached copy is current). `~` is the home directory; a
relative path starts at the terminal's foreground program's directory
(else its reported pwd, else home). The path must be a regular file
(`not_found` / `bad_request` otherwise). The server sends binary messages
of at most 64 KiB, then closes 1000; a read error closes 1011.


## The fs block (`rex cp`, revision 23)

`com.superlogical.fs`, flavor `com.superlogical.fs.fs`, copies trees of
files to and from a client. It has no view: a client makes it with
`session.new_block` (so it needs a session; `rex cp` uses whichever it
finds) and closes it with `block.close`. Its one option, `working_dir`
(absolute or `~`, must be a directory; default home), is where relative
paths start; it doesn't limit what can be reached. `--no-fs` leaves the
block out (not listed, not creatable). fs blocks aren't kept across a
restart. A block holds at most 16 transfers whose stream hasn't opened
(`conflict` past that).

Both methods hand out a `rex.data.bytes.v1` ticket for one stream that
carries a plain PAX tar: relative `/` names, a directory before what it
holds, regular files, directories and symlinks with their permission
bits (no setuid, setgid or sticky) and times; no owners. Each side ends
its output with an empty binary message. The stream closes 1000 when
done, 4006 `data stream broke a rule` when the tar breaks one, 1011
`data provider failed` when files can't be read or written.

**Upload.** `upload_begin {ref: "upload:<uuid>", path?, roots, entries,
size}` → `{ticket, expires_in_ms, path}` (absolute). `path` follows cp:
an existing directory is copied into; otherwise the one root takes that
name (a trailing `/` says it must be a directory; empty is the working
directory). The call refuses two or more roots onto one name, a missing
parent (`not_found`), and a size that would leave less than 2 GiB free
(`too_large`). The server sends its empty message at once; the tar is
unpacked into a hidden `.rex-upload-*` directory beside the destination
and checked as hostile: absolute or `..` names, a name twice, hard
links, devices, writing through a symlink the tar made, an entry before
its directory, more entries, roots or bytes than announced, and a tar
without its end marker are refused. Only after the client's empty
message and the whole tar checking out are the top-level entries moved
into place: a file replaces a file, a directory is merged into an
existing one, and a file against a directory (either way) is refused
before anything moves. The staging directory is always removed.

**Download.** `download_begin {ref: "download:<uuid>", paths,
recursive?}` → `{ticket, expires_in_ms, roots, entries, size}`. Each
path may be a `filepath.Match` pattern (no `**`); each match becomes a
top-level entry named by its last part. A named symlink is followed;
links inside directories are sent as links; devices, FIFOs and sockets
inside are skipped. Refused: a directory without `recursive`, a pattern
matching nothing (`not_found`), a bad pattern, two matches with one
name, and a match that isn't a file or directory. The tree is walked
during the call and the stream sends exactly what was counted; a file
that shrinks or can't be read by then closes 1011 without the empty
message. The client's empty message may come at once; anything else it
sends is dropped.

## The tunnel block (`rex forward`, revisions 14, 28, 29)

`com.superlogical.tunnel` forwards connections between the server's
machine and a client, as Rex 1.0.2 does (measured against one, with the
real `rex forward` as the client). `block_creator.list` describes it in
Rex's words. A client makes a tunnel with `session.new_block`; it is
detached, the client owns it, and its label defaults to its flavor.

- **`dial`** (`-L`): `{host, port}` or `{path}` (a Unix socket, absolute or
  `~/`, which need not exist yet), and `client_address` (what the owner
  listens on, for showing; at most 255 bytes). For each connection the
  owner calls `data.connect {data_ref_id}` with a ref of its own
  (`conn:<base32>`), subprotocol `rex.data.bytes.v1`; when the stream
  opens, the server connects to the target. A failed connect closes the
  stream 1001 `data provider canceled`.
- **`listen`** (`-R`): `{address (an IP; default 127.0.0.1), port (0:
  any)}` or `{path}`, and `client_target`. Each connection accepted is
  announced as `block_event connection_requested {ref, peer, client}`
  (`peer` empty for a Unix socket); only `client`, the owner, may open
  that ref's stream. One nobody opens within 30 s is reset, and so is
  every connection while the tunnel has no owner. A socket is made 0600
  (directories 0700); a stale one is replaced, a live one or another file
  refused (`conflict`, `bad_request`), and it is removed at close.
- **`ssh_agent: true`** (`listen`, revision 29): the tunnel listens on a
  socket the server picks and is the SSH agent of its session's
  terminals, those already open too. Each terminal's `SSH_AUTH_SOCK` is a
  link of its own, `t-<block>`, to `s-<session>`, which leads to the
  tunnel's socket while it's up and otherwise to the server's own agent
  (its `SSH_AUTH_SOCK` at start). They live in
  `$XDG_RUNTIME_DIR/atlantis/agent/<8 hex>/` (else
  `$TMPDIR/atlantis-<uid>/agent/…`), removed when the server stops. A
  terminal whose window moves to another session follows that session's
  agent. One per session (`conflict`); `rex forward ssh-agent` closes the
  old one first. Not on Windows, nor are Unix sockets.
- **Streams.** Bytes go as binary messages; an empty message ends that
  side (a half-close). When both sides have ended, the stream closes
  1000. A broken connection, a claim that isn't the caller's, and the
  owner changing (the owner leaving, or another taking the block with
  `session.own_block`) close it 1001; the block closing closes it 4000
  `block closed`.
- **`info`** → `{flavor, target | address, requested_path?, ssh_agent?,
  client_address | client_target?, last_owner?, connections}`.
- **Restarts.** Tunnels are kept in `sessions.json` and come back with no
  owner (`rex forward ls`: orphaned); a listen on port 0 gets a new port.
  `rex forward new` run again takes its old blocks over.

Option mistakes are refused in Rex's words, prefixed `creating
"<flavor>": `. Where Rex says `internal` for an unknown option, atlantis
says `bad_request`, and Rex hands out a ticket for any ref while atlantis
refuses a subprotocol other than `rex.data.bytes.v1` at `data.connect`.

## The onboarding block (revision 7)

`com.superlogical.onboarding.onboarding` is where a client's setup
walkthrough is: the client draws it, and the block only remembers the step,
so another client, or the same one after a restart, carries on from there.
Measured against Rex 1.0.2:

- **Option** `step`: where it starts (generation 0). Other options are
  ignored; a non-string `step` is refused in Rex's words.
- **`state`** → `{generation, step?}`; `step` is left out while it's the
  first step (`""`).
- **`set_step{step}`** moves it. Moving to the step it's on changes
  nothing; any other move bumps `generation` and sends the block event
  `step_changed {generation, step?}`.
- It has no data stream (`data.connect` is `not_found`), takes
  `block.event` and `client.key` without doing anything, and has no
  actions. Its step and generation are kept across a restart.

A block method named for another creator (`com.superlogical.terminal.title`
on this block, say) is `conflict`, in Rex's words, for every block.

## Device pairing (revision 30)

Rex pairs a phone with a server over Superlogical's relays
(`server.pairing.open`, `confirm`, `reject`, `close`, `remove`). atlantis
can't pair devices, and answers as Rex documents for a server that
can't:

- Below revision 30 each method is `revision_too_low`, as Rex has it.
- Over anything but the local Unix socket (or named pipe): `forbidden`.
- `confirm`, `reject` and `remove` check `device_id` in Rex's words
  (`device_id is required`; `device_id is not a device ID. A device ID is
  "nodekey:" followed by 64 hex digits, …`).
- Then `not_supported`.
- `server.status` has no `pairing` member, which Rex leaves out when a
  server can't pair, so apps don't offer to pair with atlantis.

## Sessions across restarts

After a restart Rex's terminals start clean, the prompt on the first row
and no scrollback (tried on a Rex server; tuxosaurus keeps nothing).
atlantis keeps sessions (`--restore`, on by default), in
`<state-dir>/sessions.json` (0600):

- Every 5 s, when anything changed: each session's structure, with the same
  ids (sessions, windows, layers, splits and ratios, blocks), labels,
  focus, zoom and floating layers, and each terminal's directory (its
  foreground program's), size and shell.
- On a clean shutdown (SIGINT, SIGTERM, `server.stop`), each terminal's
  scrollback too: the last 256 KiB, with its colours. When the shell is
  waiting at a prompt it marked (OSC 133), not that prompt: the new shell
  draws its own. Nor, when nothing was typed into a restored shell, what
  it drew (its prompt), marked or not.
- On start, the sessions come back with new shells in those directories:
  each terminal's own (a path, or a name such as `fish` or `wsl.exe` found
  on PATH), or the server's if that one is gone.
  As on Rex, each starts on a clean screen with its prompt on the first
  row; the old scrollback and a dim "restored" line are above it, a
  scroll away. When nothing ran between restarts, the old "restored" line
  is replaced, and the new one lists up to 3 earlier saves. Programs come back only
  if they said how (program resume, above); otherwise a block that ran
  something else returns as a shell. A crash loses at most 5 s of layout
  changes, and the scrollback.

`help.all` (and `GET /api/help`) is the API catalogue: each method's input
and output schemas and description, and the terminal's block methods. Its
schemas come from tuxosaurus (MIT License, Copyright (c) 2026 Wes Grimes),
filtered to what atlantis implements, with atlantis's own added; a test
checks that each is implemented.

Clients listening to everything (`event_scope: "all"`) hear
`client_joined {client}`, `client_changed {client}` (its label, its
actions) and `client_left {client_id}`, the client as `client.list` shows
it, for command lines too, as on Rex. A connection that drops isn't
announced server-wide, as on Rex: the sessions the client is attached to
hear `client_connection_changed`, and `client_left` comes when it is gone
for good (60 s later, if it doesn't come back). atlantis keeps a client
that closed its connection cleanly for those 60 s too (Rex lets it go at
once), since an app may be reconnecting.

`client_performed {client_id, action, requester, outcome, error?}` tells
them how each `client.perform` went, once it ends: `outcome` is
`performed`, `refused` (the client refused, or doesn't offer the action:
`not_supported`), `timeout`, or `failed`. `requester` is `{client_id,
info, principal}`, as in `client_perform_requested`. Rex's messages:
"NAME did not answer within 300ms", "NAME does not offer \"ACTION\"", and
"cannot ask NAME to perform \"ACTION\": the event is too large for one
control message: N bytes, limit is L" (`too_large`), NAME the client's
label, else its name. `client_script_events_dropped` is never sent:
client scripts here run key handlers only, so they have no events to
drop.

`client.inspect {client_id}` answers `{client, actions?}`: the client as
`client.list` has it, with `principal {kind, transport, display, …}`,
`connected_at`, `session_ids`, and `connection_lost_at` for a client
whose connection was lost (kept a while, so it can come back); its
declared actions apart. An unknown id is `not_found`.

`target.resolve {kinds, queries, context?, scope?}` and `target.complete
{kinds, prefix, context?, scope?}` find sessions, windows, blocks or
clients (`client` alone) by what people call them, following tuxosaurus's
rules (its tests are the reference; atlantis's own test has its cases):

- A query matches, best rank only: a whole id (then nothing else), a label
  in any case, a window's position (1 first), 4 to 32 hex digits of an id
  without dashes, its end (as Rex shows ids) or its start (atlantis's
  short ids). One match is `resolved {target}`, more `ambiguous
  {candidates}`, none `not_found`.
- An empty query is the default: the context's own client, block, window
  or session; else per session the focused block of the active window (or
  of the context block's window); for clients, the apps connected; for
  sessions, all. Without `session` among the kinds, the context's session
  narrows the pool.
- `scope.session` (and `scope.window`, for blocks) narrows the pool and
  must resolve to one ("" is its default); if not, every query answers
  what it matched, and nothing completes. A scope with `session` among the
  kinds, or `scope.window` with windows or clients, is `bad_request`.
- A target is `{kind, session_id?, window_id?, block_id?, client_id?,
  label, ordinal? (windows), where? ("window 2", "detached", "of LABEL"
  across sessions, a client's app)}`. Completions are `{value, form,
  target}`, per kind: labels, positions, then ids (atlantis: an id's first
  8 hex digits), each sorted, those starting with `prefix` (any case).

The terminal's `list_dir {path?, prefix?, limit?, files?}` lists a
directory for completing paths: a relative path is the terminal's
directory's (its foreground program's), `~` is home; directories only
unless `files`; names starting with `prefix`, in any case; in the
directory's order, at most `limit` (2000) and about 48 KiB, else
`truncated`. Entries are `{name, symlink?, file?}` (a link's kind is its
target's; broken links are left out). `status` is `ok`, `missing`,
`not_dir` or `denied`, not an error.

`client.list` entries have `actions` (name, title, category, kind) once
the client has declared its own in `client.keymap`. A command line's
client (`kind: "cli"`) is forgotten when its connection ends; others are
kept a while to reconnect.

`server.stop {if_idle?, discard?}` (Unix socket only) stops the server
after its reply. With `if_idle`, only if there are no sessions and no
other clients (command lines, `kind: "cli"`, aside): `conflict`
otherwise. With `discard` (atlantis's), the sessions are not kept: the
saved ones are removed instead of written. `server.status`'s `config`
has an `error` while the file fails to load (the previous one in use).

## Where the sources disagree

- **Bounds and rects.** Rex sends `[x,y,w,h]` arrays, as rexia does, and
  so does atlantis; tuxosaurus and older PuddleJumper use `{x,y,w,h}`
  objects. atlantis accepts both in requests.
- **An empty session.** atlantis ends a session when its last block goes;
  tuxosaurus keeps it with no windows. Rex's behaviour is to be checked.
- **`new_split` focus** defaults to false (rexia always sends `focus:true`).
