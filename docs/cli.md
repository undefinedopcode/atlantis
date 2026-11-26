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

## Global flags

Anywhere on the line, before or after the command's own arguments:

| | |
|---|---|
| `-S`, `--server SERVER` | `unix:///path` or `/path`; `ws://host:port`, `wss://host` (Tailscale's https), `host:port`. Default: this host's socket |
| `--timeout DURATION` | connecting, and each request (10s) |
| `--autostart` | start a local server if none is running (true) |
| `-v` | say more |

`--` ends the flags: what follows is a command to run.

## Sessions

A SESSION is an id (whole, or a unique start or end of it, as `ls` shows
them), a label, or a position in the list (1 is first). Left out, it is the
session the command runs in (`$REX_SESSION`, set in every shell atlantis
starts), else the only one there is.

| | |
|---|---|
| `ls` | `ID LABEL WINDOWS BLOCKS CLIENTS`; `-q` ids only, `--short=false` whole ids, `--json`. CLIENTS counts apps attached, not command lines |
| `new [LABEL] [-- COMMAND...]` | `-c`, `--cwd DIR` (default: here, when the server is local; else home), `--shell SHELL` (`none`: run COMMAND itself, else the shell runs it), `--keep-open` (keep the block when its program ends), `--window LABEL`, `--json` |
| `kill SESSION...` | ends them and their programs |
| `session inspect [SESSION]` | its windows, blocks and attached clients; `--json` has the whole view |
| `session rename [SESSION] LABEL` | |
| `session move [SESSION] (--before S \| --after S \| --index N)` | reorders; an index past the end is last |

`session new`, `session ls` and `session kill` are `new`, `ls` and `kill`.

## The server

| | |
|---|---|
| `server status` | version, pid, uptime, sessions, the configuration (and its error, if it didn't load), Tailscale; `--json` |
| `server stop` | stops it: programs end, sessions are saved for the next start (unless `--restore=false`) |
| `server stop --discard` | and saved sessions are removed; with no server running, removes `<--state-dir>/sessions.json` |
| `server stop --if-idle` | only with no sessions and no other clients (command lines aside); exit 1 otherwise |
| `server run [flags]` | `atlantis serve` |
| `version` | this program's and the server's |

## The configuration

| | |
|---|---|
| `config check [PATH]` | loads it here as the server would (default `$REX_CONFIG`, else `~/.config/rex/init.lua`) and lists its actions, bindings and diagnostics; exit 1 if it fails to load |
| `config reload` | the server reads its configuration again and clients fetch their keymaps; exit 1 if it fails to load (the previous one stays). Local only |

## Exit status

0 done; 1 failed (or `--if-idle` and not idle, or a configuration that
doesn't load); 2 wrong arguments; 130 interrupted.
