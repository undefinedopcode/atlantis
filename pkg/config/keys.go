package config

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// CanonicalKey spells one key stroke as clients match it: modifiers in the
// order ctrl, alt, shift, cmd, then the key in lower case ("esc", "space",
// "enter", "f5", "down", "a", "["), or a physical key as "[KeyA]".
func CanonicalKey(spec string) (string, error) {
	orig := spec
	mods := map[string]bool{}
	for {
		before, after, ok := strings.Cut(spec, "+")
		if !ok || before == "" || after == "" {
			break
		}
		var m string
		switch strings.ToLower(strings.TrimSpace(before)) {
		case "ctrl", "control":
			m = "ctrl"
		case "alt", "option", "opt":
			m = "alt"
		case "shift":
			m = "shift"
		case "cmd", "super", "command", "meta":
			m = "cmd"
		default:
			return "", fmt.Errorf("invalid key %q: unknown modifier %q", orig, before)
		}
		mods[m] = true
		spec = after
	}
	key := spec
	if key != " " {
		key = strings.TrimSpace(key)
	}
	switch {
	case key == "":
		return "", fmt.Errorf("invalid key %q", orig)
	case strings.HasPrefix(key, "[") && len(key) > 2:
		if !strings.HasSuffix(key, "]") || strings.ContainsFunc(key[1:len(key)-1], func(r rune) bool {
			return !(r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r)))
		}) {
			return "", fmt.Errorf("invalid key %q", orig)
		}
	default:
		key = strings.ToLower(key)
		switch key {
		case "escape":
			key = "esc"
		case "page_up", "pgup":
			key = "pageup"
		case "page_down", "pgdown":
			key = "pagedown"
		case "return":
			key = "enter"
		case " ":
			key = "space"
		case "arrow_up", "arrowup":
			key = "up"
		case "arrow_down", "arrowdown":
			key = "down"
		case "arrow_left", "arrowleft":
			key = "left"
		case "arrow_right", "arrowright":
			key = "right"
		}
		if utf8.RuneCountInString(key) > 1 && strings.ContainsFunc(key, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_')
		}) {
			return "", fmt.Errorf("invalid key %q", orig)
		}
	}
	var b strings.Builder
	for _, m := range []string{"ctrl", "alt", "shift", "cmd"} {
		if mods[m] {
			b.WriteString(m + "+")
		}
	}
	b.WriteString(key)
	return b.String(), nil
}

// CanonicalKeys canonicalises a key sequence given as an array of strings.
func CanonicalKeys(v any) ([]any, error) {
	keys := list(v)
	if len(keys) == 0 {
		return nil, fmt.Errorf("keys must be a non-empty array of strings")
	}
	out := make([]any, len(keys))
	for i, k := range keys {
		s, ok := k.(string)
		if !ok {
			return nil, fmt.Errorf("keys must be strings")
		}
		ck, err := CanonicalKey(s)
		if err != nil {
			return nil, err
		}
		out[i] = ck
	}
	return out, nil
}

func jsonShape(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	return out, json.Unmarshal(b, &out)
}
