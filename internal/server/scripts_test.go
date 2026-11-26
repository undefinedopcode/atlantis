package server

import "testing"

func TestKeySpellings(t *testing.T) {
	for _, c := range []struct {
		key  object
		want string
	}{
		{object{"key": "key_n", "mods": "ctrl", "unshifted_codepoint": float64('n'), "text": "\x0e"}, "ctrl+n"},
		{object{"key": "tab", "mods": "ctrl", "text": "\t"}, "ctrl+tab"},
		{object{"key": "enter", "text": "\r"}, "enter"},
		{object{"key": "escape"}, "esc"},
		{object{"key": "page_up", "mods": "shift"}, "shift+pageup"},
		{object{"key": "arrow_left", "mods": "super"}, "cmd+left"},
		{object{"key": "bracket_left", "mods": "ctrl+shift", "text": "{"}, "ctrl+shift+["},
		{object{"key": "digit_1", "mods": "alt"}, "alt+1"},
		{object{"key": "space", "unshifted_codepoint": float64(' '), "text": " "}, "space"},
		{object{"key": "unidentified", "text": "é"}, "é"},
	} {
		if got := logicalKey(c.key); got != c.want {
			t.Errorf("%v: %q, want %q", c.key, got, c.want)
		}
	}
	if got := physicalKey(object{"key": "key_n", "mods": "ctrl"}); got != "ctrl+[KeyN]" {
		t.Errorf("physical: %q", got)
	}
}
