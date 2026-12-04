# Who may connect

Rex trusts a caller by how they connect: there are no passwords or tokens in
the protocol. atlantis follows the rules settled for tuxosaurus.

| Transport | Principal | Rule |
|---|---|---|
| Unix socket (`--socket`, default `$XDG_RUNTIME_DIR/atlantis/control.sock`, mode 0600) | `unix`, by peer uid | the peer's uid must be the server's |
| TCP (`--listen`, default `127.0.0.1:51433`, and `--extra-listen`; plain HTTP, or TLS for `https://` endpoints) | `anonymous` | loopback only, unless `--allow-anonymous` |
| TCP or TLS, signed in with an SSH key (`--authorized-keys`, or `ssh:` principals) | `ssh`, by key fingerprint | TLS or loopback only; the account's own keys are the account itself, others need an accounts-file entry |
| TCP or TLS, signed in with an SSH certificate (`cert-authority` lines, `--trusted-user-ca-keys`) | `ssh-cert`, by the certificate's principals and CA | TLS or loopback only; a certificate naming the account is the account itself, others need an accounts-file entry |
| TCP or TLS behind an identity-aware proxy (`--proxy-listen`, `--auth-proxy`) | `oidc`, by the email, subject and groups in the proxy's signed token | the accounts file only (`oidc:EMAIL`, `oidc:group:NAME`, `oidc:*`); nothing else is accepted on that listener |
| TLS or loopback, signed in with an identity provider (`--oidc`) | `oidc`, by the email, subject and groups in the ID token | the accounts file only (`oidc:EMAIL`, `oidc:group:NAME`, `oidc:*`) |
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
- A client may name the account it wants, as Rex clients do for
  `https://ACCOUNT@host` (a `rex.as.ACCOUNT` WebSocket subprotocol beside
  the protocol itself). atlantis serves only the account it runs as:
  another account is refused with `account_unavailable` (or
  `account_unknown` if there is no such account).

## Accounts file

An accounts file says who else may use the server, in the format of Rex's
login server (`/etc/rex/accounts.jsonc`). atlantis reads
`$XDG_CONFIG_HOME/rex/accounts.jsonc` (`~/.config/rex/accounts.jsonc`), or
`serve --accounts FILE`. Without one, the rules above apply.

```jsonc
{
  "version": 1,
  "accounts": {
    // you, from any of your devices, and the CI runners
    "alice": { "principals": ["tailscale:alice@example.com", "tailscale:tag:ci"] },
  },
}
```

While a file is in force:

- Every caller a listener can identify reaches the file, which decides:
  the Tailscale listener lets in other accounts and tagged nodes too (the
  file supersedes `allow_tailnet_members`). Anonymous TCP callers still
  need loopback or `--allow-anonymous`, then must be listed as
  `anonymous`, loopback included.
- The server's own user on its Unix socket (and so over ssh) is the
  account itself and needs no entry.
- A caller may use the server if the file lets it use the server's
  account: listed under that account's name, or under `"*"` (any account
  with user ID 1000 or higher, not root). A caller who names no account
  gets its `defaults` entry (the most specific match: a login or user ID,
  then a tag, then a Tailscale wildcard, then `identified`, then
  `anonymous`; ties go to the first in the file), else the only account
  it may use. That account must be this server's.
- Principals: `tailscale:LOGIN` (or a user ID), `tailscale:tag:NAME`,
  `tailscale:*` (any person), `tailscale:tag:*` (any tagged device),
  `peer:UID`, `ssh:SHA256:FINGERPRINT` (atlantis's own: a key signed in
  with, as `ssh-keygen -l` prints it), `sshcert:PRINCIPAL` and
  `sshcert:ca:SHA256:FINGERPRINT` (atlantis's own: a certificate naming
  that principal, from any trusted CA; anything that CA signed),
  `oidc:EMAIL`, `oidc:sub:SUBJECT`, `oidc:group:NAME`, `oidc:*`
  (atlantis's own: let in by an auth proxy, or signed in with an identity
  provider, below),
  `identified`, `anonymous`. A tagged device never matches a
  person's login or `tailscale:*`. `anonymous` can't be under `"*"`, and
  anonymous callers never get root.
- Refusals are Rex's: HTTP 403 or 400 with `{error, code}`, the code one
  of `account_not_listed`, `account_not_permitted`, `account_required`
  (with `accounts` and `any_regular_account`), `account_unknown`,
  `account_unavailable`, `account_token_duplicate`.
- SIGHUP (or `server.config_reload`) reloads it and closes the
  connections whose access it removed. If the new file fails to load,
  or is gone, the previous one stays in force; a file that appears is
  taken up. A file that fails to load at start stops the server, as does
  a missing one named with `--accounts`.
- `atlantis config check` checks it and lists who may use your account.

## TLS

`--listen` and `--extra-listen` (repeatable) take `HOST:PORT` or, as Rex
spells endpoints, `http://HOST[:PORT]` or `https://HOST[:PORT]` (port 7297,
Rex's, when none is given: a Rex client given a bare host name tries https
on 443, then https on 7297, then http on 7297). An `https://` endpoint
needs a certificate:

    atlantis serve --listen https://0.0.0.0 --allow-anonymous \
        --tls-cert /etc/letsencrypt/live/build.example/fullchain.pem \
        --tls-key /etc/letsencrypt/live/build.example/privkey.pem

- PEM files, the certificate with its chain. TLS 1.2 or later, HTTP/1.1.
- A renewed certificate is taken up within seconds of the files changing
  (certbot, step-ca), and on SIGHUP. A renewal that fails to load keeps
  the certificate in use and is logged; so is a certificate within 14 days
  of expiring, at start and twice a day.
- The certificate's names, end date and SHA-256 are logged at start and
  listed in `server.status` (`listeners[].tls`, atlantis's own field) and
  `atlantis server status`. Check a self-signed certificate's SHA-256 there
  before trusting it in a client (PuddleJumper offers to, as ssh does a
  host key).
- Callers on a TLS endpoint are anonymous, as on plain TCP, unless they
  sign in with an SSH key (below): TLS hides the traffic, it doesn't say
  who is calling. Anonymous callers beyond loopback still need
  `--allow-anonymous`, and an accounts file can limit them to `anonymous`
  entries.
- `server.status` lists every listener as Rex does (`endpoint`,
  `addresses`, `transport`, `admission`, `primary`), the Unix socket first.
- Rex's own server has no TLS endpoint: it gets HTTPS from Tailscale only.
  A TLS-terminating proxy (Caddy, nginx) in front of a loopback listener
  works for both.

## SSH keys

Over an `https://` endpoint (or from this machine), a client can sign in
with an SSH key in ssh-agent, without sshd or Tailscale. This is
atlantis's own (version 1); Rex plans SSH keys in its own auth system and
hasn't published a format, so it will be added beside this one when it
does.

- **Your own keys** go in `$XDG_CONFIG_HOME/rex/authorized_keys`
  (`~/.config/rex/authorized_keys`), or `serve --authorized-keys FILE`
  (`~/.ssh/authorized_keys` works too). A caller signed in with one is
  you, as your own user on the Unix socket is, whatever the accounts file
  says. `from="…"` (addresses, CIDR blocks, globs; not host names) and
  `expiry-time="…"` apply; lines with `command=`, `restrict`, `no-pty` and
  the like are left out (such keys are meant for less than a terminal).
- **Other people's keys** are let in by the accounts file:
  `"principals": ["ssh:SHA256:…"]`. They may then sign in, and the file
  decides as for any caller.
- **Certificates** (from an SSO-backed CA such as step-ca, Teleport, Vault
  or an Entra- or Okta-backed one: sign in there, get a certificate for a
  few hours, connect) are trusted as sshd trusts them:
  - CAs: `cert-authority` lines in the authorized keys file (with
    `principals="a,b"` and `from=` honoured), and the keys in
    `$XDG_CONFIG_HOME/rex/trusted_user_ca_keys` (`--trusted-user-ca-keys`,
    sshd's `TrustedUserCAKeys` format).
  - A certificate whose principals include your account name (or, for a
    `cert-authority` line with `principals=`, one of those) is you.
    Others are let in by the accounts file: `sshcert:PRINCIPAL` or
    `sshcert:ca:SHA256:…`. A certificate with no principals is refused.
  - It must be a user certificate, within its validity (a minute's clock
    skew allowed), with `source-address` honoured. `force-command`, and
    any other critical option, gets it refused; extensions are ignored.
  - The sign-in's token ends when the certificate does, so reconnecting
    needs a current one; a connection already open stays, as with sshd.
  - The client signs with the certificate's key and sends the
    certificate as `public_key`; the login's reply describes it
    (`certificate`: `key_id`, `principals`, `serial`, `ca`,
    `valid_before`), as does `server.whoami`.
- **Revoked keys**: `$XDG_CONFIG_HOME/rex/revoked_keys`
  (`--revoked-keys`), public keys one per line, as sshd's `RevokedKeys`
  also takes: a key, a certificate's key, or a CA, revoked. OpenSSH's
  binary KRL format isn't read (a KRL file is refused, not ignored).
- The exchange: `POST /api/auth/ssh/challenge` gives a one-time challenge
  (30 s), the host id, and whether certificates may sign in
  (`certificates`: a CA is trusted); the client signs both with OpenSSH's SSHSIG
  (`ssh-keygen -Y sign`, namespace `rex-auth@atlantis`, so a signature
  made for git or anything else is no use here, nor the reverse) and posts
  `{version, challenge, public_key, signature}` to
  `POST /api/auth/ssh/login`, which gives a token for 12 hours. Its
  connections carry it as `Authorization: Bearer TOKEN`. Ed25519, ECDSA,
  RSA (SHA-2 signatures only); FIDO (`sk-`) keys should work but are
  untested.
- Only over TLS or loopback: elsewhere the endpoints and tokens are
  refused (`insecure_transport`).
- A caller the server refuses, but who might be let in by signing in, is
  told so: the refusal carries `"methods": ["ssh"]` (HTTP 401
  `authentication_required` where the transport would refuse it, or the
  accounts file's 403). `atlantis -S https://…` and PuddleJumper then
  sign in with ssh-agent's keys, certificates first, each in turn (up to
  8), and connect again. The agent is `$SSH_AUTH_SOCK`; on Windows,
  when that isn't set, Windows OpenSSH's agent service
  (`\\.\pipe\openssh-ssh-agent`). A pipe in `SSH_AUTH_SOCK` may be
  written `//./pipe/NAME`.
- **An expired certificate**: `ssh-add` won't load one, so the agent
  offers the plain key, which is refused. When no key gets in and the
  server takes certificates, the client gets a new one with a
  certificate login command, run by the shell with `ATLANTIS_SERVER`
  set (`step ssh login "$USER"`, `tsh login --proxy=…`: whatever puts a
  certificate in the agent), and tries the keys again, once:
  `$ATLANTIS_CERT_LOGIN_COMMAND` for the CLI (on the terminal, so it may
  ask), the saved server's **Certificate login** setting in PuddleJumper
  (else `$PUDDLEJUMPER_CERT_LOGIN_COMMAND`). Without one, the refusal says
  what `~/.ssh/*-cert.pub` shows: the newest certificate's end (`expired
  at 18:40`), or a valid one the agent doesn't hold (`ssh-add`).
- SIGHUP reloads the keys, CA and revoked files with the accounts file; a
  key or CA taken out (or revoked) ends its sign-ins and closes its
  connections. A file that fails to
  load keeps the previous keys (and stops the server at start).
- Refusals: `authentication_failed` (a bad signature, a challenge used
  or expired), `key_not_authorized`, `authentication_expired` (sign in
  again), `authentication_unavailable` (no keys may sign in here).

## Auth proxy

An identity-aware proxy (Cloudflare Access, Pomerium, oauth2-proxy) can do
the sign-in, with whatever identity provider it uses (Google, Entra ID,
Okta, GitHub...), and atlantis checks who it let through. This is
atlantis's own.

    atlantis serve --proxy-listen 127.0.0.1:7298

- `--proxy-listen ENDPOINT` (repeatable) is a listener for the proxy
  alone: point the proxy (or `cloudflared tunnel`) at it, and keep it where
  only the proxy can reach it (loopback, or `https://` on a private
  address; anything else is logged at start). Every request there must
  carry the proxy's signed token; nothing else is accepted, not anonymous
  callers from loopback (the proxy is on loopback), nor SSH sign-ins.
- `$XDG_CONFIG_HOME/rex/auth-proxy.jsonc` (`--auth-proxy FILE`) says whose
  tokens to take:

  ```jsonc
  // Cloudflare Access: the team, and the application's AUD tag
  {"version": 1, "cloudflare_team": "example", "audience": "4714c1358e65fe4b408ad6d4..."}

  // Pomerium: the route's domain (its issuer and audience)
  {"version": 1, "pomerium": "atlantis.example.com"}

  // oauth2-proxy --pass-authorization-header: the IdP's own ID token
  {"version": 1, "header": "Authorization", "issuer": "https://accounts.google.com",
   "audience": "CLIENT_ID.apps.googleusercontent.com"}
  ```

  By hand: `header` (`Authorization` takes a Bearer token), `issuer` (the
  token's `iss`, exactly), `audience` (one or a list; the token's `aud`
  must name one), `jwks_url` (the issuer's keys, over https; without it,
  the issuer's OpenID discovery document says), `email_claim` and
  `groups_claim` (`email`, `groups`).
- The token's signature is checked against the issuer's published keys
  (fetched at start, again hourly, and when a token names a new key: not
  more than every 30 s), and its issuer, audience, `exp` and `nbf` (a
  minute's clock skew). RS256/384/512, PS256/384/512, ES256/384/512 and
  EdDSA; never `none` or HMAC.
- Callers through it are `oidc` principals: the token's `sub`, `email`
  (left out if `email_verified` is false) and groups. Only the accounts
  file lets them in, so one is needed: `oidc:alice@example.com`
  (case-insensitive), `oidc:sub:SUBJECT`, `oidc:group:NAME` (Cloudflare
  puts no groups in its token; Entra's are object IDs), `oidc:*`.
  `server.whoami` shows the email, subject, issuer and groups.
- Who a caller is is fixed when the connection opens, as for Tailscale; a
  reload (SIGHUP) that takes them out of the accounts file, or changes the
  issuer, closes their connections. A configuration that fails to load
  keeps the previous one (and stops the server at start, as does
  `--proxy-listen` without one).
- Refusals: `authentication_required` (no token: the proxy isn't adding
  it), `authentication_failed` (a token that doesn't verify),
  `authentication_unavailable`, and the accounts file's.

### Clients behind the proxy

A proxy sends a client without its browser cookie to a sign-in page. A
sign-in command gets through: run by the shell with `ATLANTIS_SERVER` set
to the server's `http(s)://host:port`, it prints the headers every
connection carries, one `Name: value` per line (a line that is only a token
is `Authorization: Bearer TOKEN`). For Cloudflare Access, after
`cloudflared access login https://atlantis.example.com`:

    echo "cf-access-token: $(cloudflared access token -app=$ATLANTIS_SERVER)"

The atlantis CLI runs `$ATLANTIS_AUTH_COMMAND`; PuddleJumper a saved
server's sign-in command (Settings, Servers), else
`$PUDDLEJUMPER_AUTH_COMMAND`, and runs it again once if the proxy refuses
what it printed. Without one, both say that a sign-in page is in the way.

## OIDC

A client can sign in with an identity provider itself (Google, Entra ID,
Okta, any OpenID Connect issuer), with no proxy in front. This is
atlantis's own.

- `$XDG_CONFIG_HOME/rex/oidc.jsonc` (`--oidc FILE`) names the providers,
  and the app registered with each (a desktop or "public" client, with
  `http://127.0.0.1` as its redirect; any port):

  ```jsonc
  {
    "version": 1,
    "issuers": [{
      "issuer": "https://accounts.google.com",
      "client_id": "1234-abc.apps.googleusercontent.com",
      // Google's desktop apps have one, and want it: it is given to every
      // client, so it is no secret
      "client_secret": "GOCSPX-...",
    }],
  }
  ```

  Also: `scopes` (`openid email profile`), `audiences` (taken beside the
  client ID), `jwks_url` (else from the issuer's discovery document),
  `email_claim` (Entra: `preferred_username` if `email` is missing),
  `groups_claim`.
- `GET /api/auth/oidc` tells clients whom to sign in with: `{version,
  issuers: [{issuer, client_id, client_secret?, scopes}]}`. A refusal that
  signing in might help carries `"methods": ["oidc"]` (beside `"ssh"`).
- The client signs in in the browser (authorization code with PKCE, sent
  back to a loopback port), and sends the ID token as
  `Authorization: Bearer` on its control and data connections, over TLS or
  from this machine only. It is checked as an auth proxy's is: the
  issuer's keys, the issuer, the client ID as audience, `exp` and `nbf`.
  Callers are `oidc` principals, and only the accounts file lets them in.
- Who a caller is is fixed when the connection opens; an expired token
  (`authentication_expired`) is renewed by the client with its refresh
  token, and a reload that takes the issuer out, or the caller out of the
  accounts file, closes their connections.
- PuddleJumper does all this when a server asks; the atlantis CLI sends
  an ID token that `$ATLANTIS_AUTH_COMMAND` prints.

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

The other way round, atlantis's own clients (the command line,
PuddleJumper) reach a host the same way: `-S ssh://[USER@]HOST[:PORT][/SOCKET]`.
They run the system `ssh` (`$ATLANTIS_SSH` names another), so your keys,
agent and `~/.ssh/config` apply, and on the host run `rex … __internal
dial-stdio`, or `atlantis dial-stdio` where there's no `rex`.

- One login serves every connection and data stream: the first runs
  `ssh -f -N` as a ControlMaster, with its socket in
  `$XDG_RUNTIME_DIR/atlantis/ssh` (or a private directory in the temporary
  one), kept for five minutes after the last connection goes. Each
  connection then rides on it (`BatchMode`: it never asks again).
  Win32-OpenSSH has no ControlMaster, so there each connection logs in.
- A login may wait on you for up to five minutes: a passphrase, a Duo push,
  Tailscale SSH's check. Its prompts are ssh's own (the terminal, or
  `SSH_ASKPASS`), and what the host says is passed on as it comes
  (`Options.SSHStderr` in `pkg/client`). It is tried once.
- A failure says what ssh or the far end said: `ssh HOST: Permission
  denied (publickey).`, or dial-stdio's own reason.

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
  allow_tailnet_members?, outbound?, advertise_tags?, control_url?,
  auth_key?}` (while running, it changes only `allow_tailnet_members` and
  `outbound`, which every call sets), `disable`, `logout`,
  `login`, `rename {hostname}`, `status`. Each answers `{tailscale:
  <status>}`.
- Status: `{state: disabled | starting | needs_login |
  needs_machine_approval | running, hostname, dns_name, auth_url, account
  {login_name}, tailnet_name, allow_tailnet_members, outbound (left out
  when off, and while the node is off), tags, https {state:
  pending | available | unavailable, url}, error}`. It is `tailscale` in
  `server.status`, and is sent as the `tailscale_status_changed` event
  `{tailscale: <status>, state}`. rexia accepts both shapes.
- **Outbound** (API revision 32, `outbound: true`, `serve
  --tailscale-outbound`): programs on the server's machine reach their
  tailnet hosts through the node, so the machine needs no Tailscale app.
  It's off unless asked for, since every program on the machine then
  acts with the node's identity on the tailnet. A client asks, over the
  Unix socket only, with `GET /api/tailnet/dial?host=H&port=P` (`&tls=1`
  to have the server do TLS with the device, checking its certificate for
  H), upgrading to `rex.tailnet.tcp.v1`; the server answers `101` once
  connected, and every byte after belongs to the device's connection. It
  dials only addresses of hosts in its own host list (`hosts.put`): an
  endpoint without a port covers 7297 and 443 (`https://`), or 80
  (`http://`), and atlantis's 51433. Otherwise, as Rex answers: 400 for a
  missing host or port or no upgrade; 400 `bad_request` for a host that
  isn't a tailnet name (`….ts.net`) or address (100.64.0.0/10,
  fd7a:115c:a1e0::/48); 400 `not_supported` without a node; 403 over
  anything but the Unix socket; 403 `refused` for an address not in the
  host list; 409 `conflict`, at once, while the node is off, starting, or
  has outbound off; 502 when the device can't be reached.
- The atlantis command line, like rex's, connects to a `.ts.net` name or a
  Tailscale address through the server on its machine first, and by its
  own network when that server refuses (`client.Options.TailnetVia`).
