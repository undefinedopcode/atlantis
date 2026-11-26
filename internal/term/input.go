package term

import (
	"fmt"
	"math"
	"strings"
	"unicode/utf8"

	ghostty "go.mitchellh.com/libghostty"
)

// Input errors are the client's fault (bad_request).
type InputError struct{ msg string }

func (e *InputError) Error() string { return e.msg }

func inputErr(f string, a ...any) error { return &InputError{fmt.Sprintf(f, a...)} }

func str(o map[string]any, k string) string { v, _ := o[k].(string); return v }

func num(o map[string]any, k string) float64 {
	v, _ := o[k].(float64)
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}

// Key encodes a Rex key object for the program, as the terminal's modes
// (cursor keys, kitty keyboard) say:
//
//	{key:"key_a", mods:"shift+ctrl", text:"A", unshifted_codepoint:97,
//	 action:"press"|"repeat"|"release", consumed_mods:"shift"}
func (t *Terminal) Key(k map[string]any) error {
	key, err := ghostty.ParseKey(str(k, "key"))
	if err != nil {
		return inputErr("%v", err)
	}
	mods, err := ghostty.ParseMods(str(k, "mods"))
	if err != nil {
		return inputErr("%v", err)
	}
	consumed, err := ghostty.ParseMods(str(k, "consumed_mods"))
	if err != nil {
		return inputErr("%v", err)
	}
	action := ghostty.KeyActionPress
	switch str(k, "action") {
	case "", "press":
	case "repeat":
		action = ghostty.KeyActionRepeat
	case "release":
		action = ghostty.KeyActionRelease
	default:
		return inputErr("unknown key action %q", str(k, "action"))
	}
	ev, err := ghostty.NewKeyEvent()
	if err != nil {
		return err
	}
	defer ev.Close()
	ev.SetKey(key)
	ev.SetMods(mods)
	ev.SetConsumedMods(consumed)
	ev.SetUTF8(str(k, "text"))
	ev.SetUnshiftedCodepoint(rune(num(k, "unshifted_codepoint")))
	ev.SetAction(action)
	enc, err := ghostty.NewKeyEncoder()
	if err != nil {
		return err
	}
	defer enc.Close()

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return ErrClosed
	}
	enc.SetOptFromTerminal(t.vt)
	data, err := enc.Encode(ev)
	if err != nil {
		return err
	}
	t.in.write(data)
	return nil
}

// Paste sends text, bracketed if the program asked for that.
func (t *Terminal) Paste(text string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return ErrClosed
	}
	bracketed, err := t.vt.Mode(ghostty.ModeBracketedPaste)
	if err != nil {
		return err
	}
	data, err := ghostty.PasteEncode([]byte(text), bracketed)
	if err != nil {
		return err
	}
	t.in.write(data)
	return nil
}

// Focus tells the program it gained or lost focus, if it asked to know.
func (t *Terminal) Focus(in bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return ErrClosed
	}
	enabled, err := t.vt.Mode(ghostty.ModeFocusEvent)
	if err != nil || !enabled {
		return err
	}
	ev := ghostty.FocusLost
	if in {
		ev = ghostty.FocusGained
	}
	data, err := ghostty.FocusEncode(ev)
	if err != nil {
		return err
	}
	t.in.write(data)
	return nil
}

// Mouse reports a mouse event at a cell to a program tracking the mouse:
// {action:"press"|"motion"|"release", x, y, mods, button?}. Without tracking
// it is dropped (selection is the client's).
func (t *Terminal) Mouse(m map[string]any) error {
	var button ghostty.MouseButton
	var err error
	hasButton := str(m, "button") != ""
	if hasButton {
		if button, err = ghostty.ParseMouseButton(str(m, "button")); err != nil {
			return inputErr("%v", err)
		}
	}
	mods, err := ghostty.ParseMods(str(m, "mods"))
	if err != nil {
		return inputErr("%v", err)
	}
	var action ghostty.MouseAction
	switch str(m, "action") {
	case "", "press":
		action = ghostty.MouseActionPress
	case "release":
		action = ghostty.MouseActionRelease
	case "motion":
		action = ghostty.MouseActionMotion
	default:
		return inputErr("unknown mouse action %q", str(m, "action"))
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.mouseLocked(button, hasButton, mods, action, num(m, "x"), num(m, "y"))
}

func (t *Terminal) mouseLocked(button ghostty.MouseButton, hasButton bool, mods ghostty.Mods,
	action ghostty.MouseAction, x, y float64) error {
	if t.closed {
		return ErrClosed
	}
	if tracking, err := t.vt.MouseTracking(); err != nil || !tracking {
		return err
	}
	if t.mouse == nil {
		enc, err := ghostty.NewMouseEncoder()
		if err != nil {
			return err
		}
		t.mouse = enc
	}
	t.mouse.SetOptFromTerminal(t.vt)
	t.mouse.SetOptSize(ghostty.MouseEncoderSize{ScreenWidth: uint32(t.cols * t.cellW), ScreenHeight: uint32(t.rows * t.cellH),
		CellWidth: uint32(t.cellW), CellHeight: uint32(t.cellH)})
	ev, err := ghostty.NewMouseEvent()
	if err != nil {
		return err
	}
	defer ev.Close()
	if hasButton {
		ev.SetButton(button)
	}
	ev.SetMods(mods)
	ev.SetAction(action)
	// The middle of the cell.
	ev.SetPosition(ghostty.MousePosition{X: float32((x + 0.5) * float64(t.cellW)), Y: float32((y + 0.5) * float64(t.cellH))})
	data, err := t.mouse.Encode(ev)
	if err != nil {
		return err
	}
	t.in.write(data)
	return nil
}

// Wheel scrolls: {x, y, delta_x, delta_y, delta_mode?, mods?}. A program
// tracking the mouse gets wheel buttons; otherwise the screen's viewport
// scrolls (by lines, or pixels / pages as delta_mode says). Up is negative.
func (t *Terminal) Wheel(w map[string]any) error {
	dx, dy := num(w, "delta_x"), num(w, "delta_y")
	if dx == 0 && dy == 0 {
		return nil
	}
	mods, err := ghostty.ParseMods(str(w, "mods"))
	if err != nil {
		return inputErr("%v", err)
	}
	mode := str(w, "delta_mode")
	if mode != "" && mode != "line" && mode != "pixel" && mode != "page" {
		return inputErr("unknown wheel delta mode %q", mode)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return ErrClosed
	}
	tracking, err := t.vt.MouseTracking()
	if err != nil {
		return err
	}
	if tracking {
		name := "four" // up
		switch {
		case math.Abs(dx) > math.Abs(dy) && dx < 0:
			name = "six"
		case math.Abs(dx) > math.Abs(dy):
			name = "seven"
		case dy > 0:
			name = "five"
		}
		button, _ := ghostty.ParseMouseButton(name)
		return t.mouseLocked(button, true, mods, ghostty.MouseActionPress, num(w, "x"), num(w, "y"))
	}
	switch mode {
	case "pixel":
		dy /= float64(max(t.cellH, 1))
	case "page":
		dy *= float64(t.rows)
	}
	if lines := int(math.Round(dy)); lines != 0 {
		t.vt.ScrollViewportDelta(lines)
	}
	return nil
}

// Event handles a block.event: {type, payload}, with type key, paste, mouse,
// wheel or focus (optionally prefixed "input.").
func (t *Terminal) Event(ev map[string]any) error {
	p, _ := ev["payload"].(map[string]any)
	if p == nil {
		p = map[string]any{}
	}
	switch strings.TrimPrefix(str(ev, "type"), "input.") {
	case "key":
		return t.Key(p)
	case "paste":
		return t.Paste(str(p, "text"))
	case "mouse":
		return t.Mouse(p)
	case "wheel":
		return t.Wheel(p)
	case "focus":
		return t.Focus(str(p, "action") != "out")
	}
	return inputErr("unsupported input event %q", str(ev, "type"))
}

// physicalKeys: W3C code names ("KeyN", "ArrowLeft") by lower case.
var physicalKeys = func() map[string]bool {
	out := map[string]bool{}
	for k := ghostty.Key(1); k < 512; k++ {
		name := k.String()
		if name == "unidentified" || name == "" || strings.HasPrefix(name, "Key(") {
			continue
		}
		parts := strings.Split(name, "_")
		for i, p := range parts {
			if p != "" {
				parts[i] = strings.ToUpper(p[:1]) + p[1:]
			}
		}
		out[strings.ToLower(strings.Join(parts, ""))] = true
	}
	return out
}()

// KnownKey: a canonical key stroke ("ctrl+n", "cmd+left", "alt+[KeyN]")
// names a key there is.
func KnownKey(stroke string) bool {
	key := stroke
	if i := strings.LastIndex(stroke[:max(len(stroke)-1, 0)], "+"); i >= 0 {
		key = stroke[i+1:]
	}
	if strings.HasPrefix(key, "[") && strings.HasSuffix(key, "]") {
		return physicalKeys[strings.ToLower(key[1:len(key)-1])]
	}
	if utf8.RuneCountInString(key) <= 1 || key == "space" || key == "esc" {
		return true
	}
	switch key {
	case "left", "right", "up", "down":
		key = "arrow_" + key
	case "pageup", "pagedown":
		key = "page_" + key[4:]
	}
	_, err := ghostty.ParseKey(key)
	return err == nil
}
