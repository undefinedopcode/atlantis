# Who may connect

Rex trusts a caller by how they connect: there are no passwords or tokens in
the protocol. atlantis follows the rules settled for tuxosaurus.

| Transport | Principal | Rule |
|---|---|---|
| Unix socket (`--socket`, default `$XDG_RUNTIME_DIR/atlantis/control.sock`, mode 0600) | `unix`, by peer uid | the peer's uid must be the server's |
| TCP (`--listen`, default `127.0.0.1:51433`) | `anonymous` | loopback only, unless `--allow-anonymous` |
| Tailscale (not yet) | the tailnet login | the node's owner only by default; other accounts and tagged nodes get 403 |

- Everyone anonymous is one principal. A Tailscale identity covers all of
  that user's devices.
- Data tickets, data-stream resume tokens and control reconnect tokens are
  bound to the principal that got them. Presented by another, a ticket gets
  `82 01` and close 1008, and a reconnect token starts a new client.
- Requests carrying an `Origin` header (browsers) are refused with 403.
