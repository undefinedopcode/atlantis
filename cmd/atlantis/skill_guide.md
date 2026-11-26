---
name: atlantis
description: Use the `atlantis` command line to work with terminals in an atlantis (Rex) session. Use it when running inside one ($REX_BLOCK is set), or when asked to open terminals, tabs or splits; run dev servers, watchers or tests in another terminal; read another terminal's output; or type into a REPL or other interactive program.
---

# atlantis: terminals you can drive

atlantis is a Rex server: it keeps terminal sessions (sessions → windows,
i.e. tabs → blocks, i.e. terminals) that apps like PuddleJumper show. The
`atlantis` command talks to it.{{PATH_NOTE}}

## Where you are

If `$REX_BLOCK` is set, you are running in an atlantis terminal: `$REX_SESSION`
is your session and `$REX_BLOCK` your own terminal, and commands act there
unless told otherwise. `atlantis block ls` lists the session's terminals
(yours is marked `(here)`); `atlantis window ls` its tabs. Without
`$REX_BLOCK` you are outside atlantis: `atlantis ls` lists sessions, and you
name one with `-s SESSION`.

Sessions, windows and blocks are named by id (or its first 8 hex digits, as
the lists show), label (any case), or a tab's position (1 is first). A name
that fits more than one is refused with the choices. Give the terminals you
open a `--label` (one not already used), and use it after; or keep the short
id they print.

## Recipes

Start a long-running program (a dev server, a watcher) in a new tab,
without moving the user's focus, and wait until it is ready:

```sh
atlantis run --label dev --focus=false -- npm run dev
timeout 60 sh -c 'until atlantis capture -b dev --trim | grep -q "listening"; do sleep 1; done'
```

Run tests in a split beside you, get their exit status, then read and close:

```sh
atlantis split --label tests --focus=false --keep-open --wait -- go test ./...
echo "exit $?"
atlantis capture -b tests --trim | tail -60
atlantis block close tests
```

(`--keep-open` keeps the terminal after the program ends, so its output can
still be read; without it the terminal closes when the program does.)

Type into an interactive program (psql, a REPL, a TUI) and read the result:

```sh
atlantis split --label db --focus=false -- psql mydb
atlantis send -b db 'select count(*) from users;'
atlantis send-key -b db enter
sleep 1; atlantis capture -b db --trim | tail -20
atlantis send-key -b db ctrl+c        # interrupt; ctrl+d, esc, up, f5, ... likewise
```

Other things:

- `atlantis split --split below ...`: split `right` (default), `left`,
  `above` or `below`; `--ratio 30` makes the new terminal 30%; `-b BLOCK` splits
  beside another terminal than yours.
- `atlantis run -- CMD` opens a new tab (`window new LABEL -- CMD` too);
  `run --split DIR` is `split`.
- `atlantis wait BLOCK`: until its program ends; the exit status is its.
- `atlantis capture -b BLOCK`: a terminal's screen and scrollback (all of it:
  use `--trim` and `tail`). `--format vt` keeps colours.
- `atlantis window ls -A`, `block ls -A`: every session's.
- `atlantis events -s SESSION`: what happens there, live (exits, titles,
  directories, bells). `atlantis api list` / `api describe` / `api call` for
  anything the commands don't cover.

## Rules

- Don't type into, interrupt or close terminals you didn't open unless the
  user asks; never `atlantis kill` a session, `window close` a tab you didn't
  open, or `server stop`, unless asked.
- Close what you opened (`atlantis block close LABEL`) when you are done with
  it. If you leave something running on purpose (a dev server), say so.
- Prefer `--focus=false`: focus moves what the user is looking at.
- `send` types text exactly; it doesn't press Enter. Follow it with
  `send-key enter` (or end the text with a newline).
- Programs in these terminals keep running after you finish, and the user
  can see them: label them so they know what they are.
{{SESSION_NAMING}}
<!-- installed by atlantis skill setup: guide {{VERSION}}; session-naming {{NAMING}} -->
