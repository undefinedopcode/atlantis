# tmux import: proof of concept

`atlantis import tmux` (docs/cli.md) does this now; these scripts are the
proof of concept it started from, and `make-session.sh` still makes a
handy session to try it on. What they do: rebuild a tmux session
as a Rex session with `session.create`. Windows, splits and their ratios,
working directories and scrollback (with colours) come back; running
programs other than a shell don't (they're reported on stderr).

- `tmux2rex.py SOCKET SESSION DUMPDIR > request.json`: read the tmux
  session and print the request. tmux's splits can hold any number of panes,
  so they become nested two-way splits ("first | the rest"). It reads both
  layout formats: the classic `csum,WxH,X,Y{…}` string, and the JSON that
  tmux's development builds (next-3.9) give. A block has no option for its
  scrollback, so each runs `sh -c 'cat dump; rm dump; exec $SHELL -l'` with
  shell `none`, the dump from `capture-pane -p -e -J -S -`.
- `make-session.sh SOCKET`: a test session on its own tmux server.
- `check.sh SOCKET SERVER [CLI]`: import it and check each block.

```sh
dev/tmuximport/make-session.sh pjimport
bin/atlantis --listen 127.0.0.1:51499 --socket "" --state-dir /tmp/st &
dev/tmuximport/check.sh pjimport http://127.0.0.1:51499 bin/atlantis
tmux -L pjimport kill-server
```

It works unchanged against the official server too
(`check.sh pjimport unix:///path/rex.sock rex`).
