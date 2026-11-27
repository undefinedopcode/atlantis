package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
)

const terminalMethods = "com.superlogical.terminal."

func (t *target) blockCall(c *cli, method string, args object) (object, error) {
	if args == nil {
		args = object{}
	}
	return c.call(t.conn, terminalMethods+method, object{"session_id": t.session.ID,
		"block_id": str(t.block, "block_id"), "args": args})
}

// capture: a terminal's screen and scrollback.
func cmdCapture(c *cli, args []string) error {
	fs := c.flags("[-b BLOCK] [-s SESSION] [-w WINDOW] [--format text|html|vt] [--trim] [--unwrap]")
	tf := addTargetFlags(fs, true, true)
	format := fs.String("format", "text", "text, html or vt (with its colours, as escapes)")
	trim := fs.Bool("trim", false, "without trailing blank lines and spaces")
	unwrap := fs.Bool("unwrap", false, "lines the terminal wrapped joined again")
	words, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) > 0 {
		return usageError{"capture takes no arguments (-b BLOCK names the block)"}
	}
	f := *format
	switch f {
	case "text", "plain":
		f = "text" // Rex's name; atlantis takes "plain" too
	case "html", "vt":
	default:
		return usageError{"--format is text, html or vt"}
	}
	t, err := c.target(tf, "", true)
	if err != nil {
		return err
	}
	defer t.conn.Close()
	r, err := t.blockCall(c, "format", object{"format": f, "trim": *trim, "unwrap": *unwrap})
	if err != nil {
		return err
	}
	content := str(r, "content")
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	_, err = io.WriteString(c.out, content)
	return err
}

// send: text to a terminal, as if typed (or pasted, for a program that
// asked to know). Without TEXT, standard input.
func cmdSend(c *cli, args []string) error {
	fs := c.flags("[TEXT...] [-b BLOCK] [-s SESSION] [-w WINDOW]")
	tf := addTargetFlags(fs, true, true)
	words, rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	words = append(words, rest...)
	var text string
	if len(words) > 0 {
		text = strings.Join(words, " ")
	} else {
		data, err := io.ReadAll(c.stdin())
		if err != nil {
			return err
		}
		text = string(data)
	}
	if text == "" {
		return nil
	}
	t, err := c.target(tf, "", true)
	if err != nil {
		return err
	}
	defer t.conn.Close()
	// In pieces: a request's data is one JSON string.
	for len(text) > 0 {
		n := min(len(text), 32<<10)
		for n < len(text) && !isRuneStart(text[n]) {
			n--
		}
		if _, err := t.blockCall(c, "write", object{"data": text[:n]}); err != nil {
			return err
		}
		text = text[n:]
	}
	return nil
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }

func (c *cli) stdin() io.Reader { return os.Stdin }

// send-key: keys as the keymap spells them ("ctrl+c", "enter", "shift+tab",
// "f5", "a"), each pressed and released, encoded as the program asked
// (cursor modes, the kitty keyboard protocol).
func cmdSendKey(c *cli, args []string) error {
	fs := c.flags("KEY... [--action press|release|repeat] [-b BLOCK] [-s SESSION] [-w WINDOW]")
	tf := addTargetFlags(fs, true, true)
	action := fs.String("action", "", "send only this: press, release or repeat (default: press and release)")
	words, rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	words = append(words, rest...)
	if len(words) == 0 {
		return usageError{"which keys? (ctrl+c, enter, shift+tab, f5, a, ...)"}
	}
	actions := []string{"press", "release"}
	switch *action {
	case "":
	case "press", "release", "repeat":
		actions = []string{*action}
	default:
		return usageError{"--action is press, release or repeat"}
	}
	var keys []object
	for _, w := range words {
		k, err := keyEvent(w)
		if err != nil {
			return usageError{err.Error()}
		}
		keys = append(keys, k)
	}
	t, err := c.target(tf, "", true)
	if err != nil {
		return err
	}
	defer t.conn.Close()
	for _, k := range keys {
		for _, a := range actions {
			ev := object{}
			for key, v := range k {
				ev[key] = v
			}
			ev["action"] = a
			if a == "release" {
				delete(ev, "text")
			}
			if _, err := c.call(t.conn, "client.key", object{"session_id": t.session.ID,
				"block_id": str(t.block, "block_id"), "key": ev}); err != nil {
				return err
			}
		}
	}
	return nil
}

// US layout: a shifted symbol's key, and the key names for punctuation.
var (
	shiftedSymbols = map[rune]rune{'~': '`', '!': '1', '@': '2', '#': '3', '$': '4', '%': '5', '^': '6', '&': '7',
		'*': '8', '(': '9', ')': '0', '_': '-', '+': '=', '{': '[', '}': ']', '|': '\\', ':': ';', '"': '\'',
		'<': ',', '>': '.', '?': '/'}
	punctuation = map[rune]string{'`': "backquote", '-': "minus", '=': "equal", '[': "bracket_left",
		']': "bracket_right", '\\': "backslash", ';': "semicolon", '\'': "quote", ',': "comma", '.': "period", '/': "slash"}
	namedKeys = map[string]string{"enter": "enter", "return": "enter", "tab": "tab", "backspace": "backspace",
		"esc": "escape", "escape": "escape", "space": "space", "delete": "delete", "del": "delete", "insert": "insert",
		"home": "home", "end": "end", "pageup": "page_up", "page_up": "page_up", "pagedown": "page_down",
		"page_down": "page_down", "up": "arrow_up", "down": "arrow_down", "left": "arrow_left", "right": "arrow_right",
		"arrow_up": "arrow_up", "arrow_down": "arrow_down", "arrow_left": "arrow_left", "arrow_right": "arrow_right"}
)

// keyEvent reads a key in the keymap's spelling into a client.key object:
// {key, mods, text, unshifted_codepoint, consumed_mods}.
func keyEvent(spec string) (object, error) {
	parts := strings.Split(spec, "+")
	name := parts[len(parts)-1]
	mods := parts[:len(parts)-1]
	switch {
	case spec == "+":
		name, mods = "+", nil
	case strings.HasSuffix(spec, "++"): // ctrl++: the + key
		name, mods = "+", parts[:len(parts)-2]
	case name == "":
		return nil, fmt.Errorf("%s: no key", spec)
	}
	var ctrl, alt, shift, super bool
	for _, m := range mods {
		switch strings.ToLower(m) {
		case "ctrl", "control":
			ctrl = true
		case "alt", "opt", "option", "meta":
			alt = true
		case "shift":
			shift = true
		case "cmd", "super", "command", "win":
			super = true
		default:
			return nil, fmt.Errorf("%s: unknown modifier %q", spec, m)
		}
	}
	ev := object{}
	var text string
	var unshifted rune
	lower := strings.ToLower(name)
	switch r := []rune(name); {
	case namedKeys[lower] != "":
		ev["key"] = namedKeys[lower]
		if lower == "space" {
			text, unshifted = " ", ' '
		}
	case len(lower) >= 2 && lower[0] == 'f' && isDigits(lower[1:]):
		ev["key"] = lower
	case len(r) == 1 && r[0] < 128 && unicode.IsLetter(r[0]):
		base := unicode.ToLower(r[0])
		if unicode.IsUpper(r[0]) {
			shift = true
		}
		ev["key"], unshifted = "key_"+string(base), base
		text = string(base)
		if shift {
			text = string(unicode.ToUpper(base))
		}
	case len(r) == 1 && r[0] >= '0' && r[0] <= '9':
		ev["key"], unshifted, text = "digit_"+string(r[0]), r[0], string(r[0])
		if shift {
			for sym, base := range shiftedSymbols {
				if base == r[0] {
					text = string(sym)
				}
			}
		}
	case len(r) == 1 && r[0] == ' ':
		ev["key"], text, unshifted = "space", " ", ' '
	case len(r) == 1 && shiftedSymbols[r[0]] != 0:
		base := shiftedSymbols[r[0]]
		shift = true
		ev["key"], unshifted, text = keyNameOf(base), base, string(r[0])
	case len(r) == 1 && punctuation[r[0]] != "":
		ev["key"], unshifted, text = punctuation[r[0]], r[0], string(r[0])
		if shift {
			for sym, base := range shiftedSymbols {
				if base == r[0] {
					text = string(sym)
				}
			}
		}
	default:
		return nil, fmt.Errorf("%s: unknown key %q", spec, name)
	}
	var m []string
	for _, on := range []struct {
		set  bool
		name string
	}{{shift, "shift"}, {ctrl, "ctrl"}, {alt, "alt"}, {super, "super"}} {
		if on.set {
			m = append(m, on.name)
		}
	}
	if len(m) > 0 {
		ev["mods"] = strings.Join(m, "+")
	}
	if unshifted != 0 {
		ev["unshifted_codepoint"] = int(unshifted)
	}
	// Text is what the key types: none under ctrl, alt or cmd.
	if text != "" && !ctrl && !alt && !super {
		ev["text"] = text
		if shift {
			ev["consumed_mods"] = "shift"
		}
	}
	return ev, nil
}

func keyNameOf(base rune) string {
	if base >= '0' && base <= '9' {
		return "digit_" + string(base)
	}
	return punctuation[base]
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}
