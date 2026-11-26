# Configuration, keymaps and actions

atlantis reads Rex's Lua configuration: `$REX_CONFIG`, else
`$XDG_CONFIG_HOME/rex/init.lua` (`~/.config/rex/init.lua`), or `--config
PATH`. A missing file is an empty configuration. The file runs with Lua's
standard libraries and the server's permissions; `require` finds modules
beside it. Reload with `server.config_reload` (Unix socket only) or
`SIGHUP`. A file that fails to load leaves the previous one in use, and
the error appears in `client.keymap`'s diagnostics.

```lua
rex.action{
  name = 'new_shell', title = 'New Shell', category = 'Session',
  run = function(ctx, args)          -- ctx: client_id, origin, session_id?, block_id?
    return rex.call('session.new_window', {
      session_id = ctx.session_id,
      layout = rex.layout.block{flavor = 'com.superlogical.terminal.shell', options = {}},
    })
  end,
}
rex.bind('ctrl+shift+n', 'new_shell')           -- 'a>b' is a sequence
rex.bind('resize/h', 'pane.resize', {dx = -1})  -- 'mode/keys' binds in a mode
rex.unbind('ctrl+shift+t')                      -- drops the client's default
rex.mode{name = 'resize', exclusive = true}
rex.host{label = 'Build host', endpoints = {'build.example.ts.net'}}
```

While an action runs:

| | |
|---|---|
| `rex.call(method, payload)` | any control method, as the client that ran the action; errors raise `"<code>: <message>"` |
| `rex.perform(action, args?)` | runs one of that client's own actions (`client_perform_requested`) and gives its result |
| `rex.block.call(creator, method, args?)` | a block method on the block the action runs for, as Rex's: `rex.block.call('com.superlogical.terminal', 'write', {data = 'git status\r'})`. Gives the result, or `nil` and `"<code>: <message>"` (not raised); an action run without a block gets `nil, "bad_request: …"` |
| `rex.client.queue(action, args?)` | the same, once the action has returned |
| `rex.ui.input{title, placeholder?, value?, confirm?}` | the text, or `nil, 'cancelled'` |
| `rex.ui.pick{title, items = {{id, title?, …}}, multiple?, allow_other?}` | the id (ids if `multiple`; `{text}` for another answer), or `nil, 'cancelled'` |
| `rex.log(…)` | to the server log |

Prompts need a client at API revision 17 or later. Actions run one at a
time per configuration (a Lua state isn't concurrent), so one waiting on
a prompt holds up others until it is answered.

## Methods

- `client.keymap {actions?, defaults?, overrides?, server_actions?}` →
  `{bindings, modes, actions, diagnostics, config {hash, generation, path,
  exists, instance_id}}`. Layers apply in order: the client's `defaults`,
  the configuration, the client's `overrides`; each layer's removals drop
  earlier bindings, and later bindings come first (clients take the first
  match). `actions` lists the configuration's actions (kind `lua`) and the
  block actions (kind `block`), unless `server_actions` is `configured` or
  `none`. A client that declares its `actions` is warned of configuration
  bindings to actions nobody has.
- `client.action {action, origin?, args?, session_id?, block_id?}` →
  `{result?}`. Runs a configured action, or `com.superlogical.terminal.clear`
  / `.reset` on the block (default: the session's focused one). A client's
  actions run in order, apart from its other requests, so it can answer
  prompts meanwhile. A Lua error is `action_failed`; an unknown action
  `not_found`.
- `client.perform {action, args?, client_id?, origin?, session_id?,
  block_id?, timeout_ms?}` → `{performed_by, result?}`. Without
  `client_id`, the most recently active other client that declared its
  actions. 30 s by default, at most 3660 s. An action the target didn't
  declare is `not_supported`.
- `client.reply {call_id, result | error {code, message}}` answers
  `client_perform_requested` and `client_prompt_requested`.
- `server.config_reload` → `{config, generation, hash, diagnostics}`;
  every client gets `keymap_changed {hash, generation}`. A failed load
  changes the hash too, so clients fetch the keymap and see why.
- `hosts.list` → `{hosts: [{id, label, endpoints, source: config | api}]}`;
  `hosts.put {host {id?, label, endpoints}}`, `hosts.remove {id}`. Saved
  hosts live in `<state-dir>/hosts.json` and override a configured host
  with the same id; removing a configured host hides it. Changes send
  `hosts_changed {hash}`.
