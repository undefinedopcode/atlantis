# gopher-lua, as atlantis carries it

A copy of [github.com/yuin/gopher-lua](https://github.com/yuin/gopher-lua)
v1.1.2 (MIT, see LICENSE), used through a `replace` in atlantis's go.mod.
atlantis changes it where it differed from Lua 5.1, as Rex fixed its own
fork (measured against Rex 1.0.2's `rex do`; `_atlantis/*.rex` hold what
Rex printed, and `atlantis_test.go` checks this copy prints the same).

Each change is marked `atlantis:` in the source.

- **Multiple assignment** reads every value before it assigns any
  (`a, b = b, a` gave `2, 2`), and assigns each from where it was put
  (`f, a.d = f, d`).
- **Table constructors**: a call ending one after named fields is one
  value, in its field (`{"a", n = f()}` put `f`'s results in the list
  too).
- **Generic for** fills its three slots whatever the number of names
  (`for k, v in next, t` started from a stale control value).
- **table.concat**: the range as given, built in Go (big tables overflowed
  the registry).
- **Strings**: `gsub` takes a number as its replacement, `gmatch` doesn't
  anchor on `^`, `find`'s start is Lua 5.1's, `%f[set]` frontier patterns,
  `string.char` refuses values over 255, `%d` of NaN is an error and of an
  infinity the largest integer.
- **Numbers** print as `inf`, `-inf`, `nan` and `-0`; `math.huge` is
  infinity; strings parse as Lua 5.1 reads them (hex fractions and `p`
  exponents, no octal, no `inf`/`nan` words) for `tonumber`, coercion and
  literals; `tonumber` with a base takes a sign.
- **math.random** checks its interval as Lua 5.1 does, with a generator of
  each state's own (`randomseed` repeats it).
- **Coroutines**: yielding inside `pcall` is an error, as in Lua 5.1 (it
  crashed resuming).
- **io**: the standard files can't be closed.
- **Error positions** show a file chunk (`@name`) without its `@`.

The `_vm.go` and `_state.go` templates (go-inline) aren't regenerated;
`where` is patched in both.
