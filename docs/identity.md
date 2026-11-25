# Who may connect

Rex trusts a caller by how they connect: there are no passwords or tokens in
the protocol. atlantis follows the rules settled for tuxosaurus.

| Transport | Principal | Rule |
|---|---|---|
| Unix socket (`--socket`, default `$XDG_RUNTIME_DIR/atlantis/control.sock`, mode 0600) | `unix`, by peer uid | the peer's uid must be the server's |
| TCP (`--listen`, default `127.0.0.1:51433`) | `anonymous` | loopback only, unless `--allow-anonymous` |
| ssh, through `dial-stdio` | `unix`, as the ssh login | as the Unix socket: the login must be the server's user |
| Tailscale (`--tailscale`, or `server.tailscale.enable`) | `tailscale`, by tailnet user (a tagged node is its own) | the account that enrolled the node only; other accounts and tagged nodes get 403, unless `allow_tailnet_members` |

- Everyone anonymous is one principal. A Tailscale identity covers all of
  that user's devices.
- Data tickets, data-stream resume tokens and control reconnect tokens are
  bound to the principal that got them. Presented by another, a ticket gets
  `82 01` and close 1008, and a reconnect token starts a new client.
- Requests carrying an `Origin` header (browsers) are refused with 403.
- Only a Unix-socket caller may change Tailscale settings
  (`server.tailscale.*`); anyone else gets `forbidden`.

## ssh

Rex clients reach a host over `ssh://[USER@]HOST[:PORT][/SOCKET]` by
running, there,

    sh -c 'PATH="$HOME/.local/bin:$PATH"; exec rex [-S unix://SOCKET] __internal dial-stdio'

and speaking the protocol over ssh's stdio. atlantis answers to that
spelling, so linking it as `~/.local/bin/rex` on the host is enough:

    ln -s /path/to/atlantis ~/.local/bin/rex

`atlantis dial-stdio [-S unix://SOCKET]` is the same thing by its own name.
It relays stdin and stdout to the server's Unix socket (the default socket
when no `-S` is given); the caller is then a `unix` principal with the ssh
login's uid. If nothing is listening on the default socket, it starts a
server first (`serve --socket … --listen ""`, detached, logging to
`<state>/server.log`), unless `--autostart=false`. It never starts one for
an explicit `-S`.

## Tailscale

atlantis joins the tailnet as a node of its own (tsnet), named `atlantis`
unless given a hostname. Clients reach it as a bare host,
`atlantis.<tailnet>.ts.net` (Rex reads that as `https://…:443`; this needs
HTTPS certificates enabled on the tailnet), or `http://atlantis` (port 80).

- Enrolling: the first start needs a login; the URL is logged and appears
  in `server.status` (`tailscale.auth_url`). `TS_AUTHKEY` enrols without
  one. The node's keys live in `<state-dir>/tailscale/`.
- HTTPS: once the node is running, atlantis fetches its Let's Encrypt
  certificate through Tailscale before reporting `https.state: available`,
  so the first client isn't the one that waits for it (or fails during it).
- Enabled stays enabled across restarts (`<state-dir>/tailscale.json`)
  until `server.tailscale.disable` (or `logout`, which also forgets the
  enrolment).
- Turning it off drops every Tailscale caller's connections and streams.
- Methods (Unix socket only): `server.tailscale.enable {hostname?,
  allow_tailnet_members?, advertise_tags?, control_url?, auth_key?}` (while
  running, it changes only `allow_tailnet_members`), `disable`, `logout`,
  `login`, `rename {hostname}`, `status`. Each answers `{tailscale:
  <status>}`.
- Status: `{state: disabled | starting | needs_login |
  needs_machine_approval | running, hostname, dns_name, auth_url, account
  {login_name}, tailnet_name, allow_tailnet_members, tags, https {state:
  pending | available | unavailable, url}, error}`. It is `tailscale` in
  `server.status`, and is sent as the `tailscale_status_changed` event
  `{tailscale: <status>, state}`. rexia accepts both shapes.
