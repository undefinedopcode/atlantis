package term

import (
	"fmt"

	ghostty "go.mitchellh.com/libghostty"
	"golang.org/x/sys/unix"
)

// The modes a program can set, named as Ghostty names them, ANSI modes
// first, each group by number, with whether each is on in a new terminal
// (Ghostty's defaults; atlantis changes none).
var modeTable = []struct {
	name   string
	number uint16
	ansi   bool
	on     bool
}{
	{"disable_keyboard", 2, true, false},
	{"insert", 4, true, false},
	{"send_receive_mode", 12, true, true},
	{"linefeed", 20, true, false},
	{"cursor_keys", 1, false, false},
	{"132_column", 3, false, false},
	{"slow_scroll", 4, false, false},
	{"reverse_colors", 5, false, false},
	{"origin", 6, false, false},
	{"wraparound", 7, false, true},
	{"autorepeat", 8, false, false},
	{"mouse_event_x10", 9, false, false},
	{"cursor_blinking", 12, false, false},
	{"cursor_visible", 25, false, true},
	{"enable_mode_3", 40, false, false},
	{"reverse_wrap", 45, false, false},
	{"alt_screen_legacy", 47, false, false},
	{"keypad_keys", 66, false, false},
	{"backarrow_key_mode", 67, false, false},
	{"enable_left_and_right_margin", 69, false, false},
	{"mouse_event_normal", 1000, false, false},
	{"mouse_event_button", 1002, false, false},
	{"mouse_event_any", 1003, false, false},
	{"focus_event", 1004, false, false},
	{"mouse_format_utf8", 1005, false, false},
	{"mouse_format_sgr", 1006, false, false},
	{"mouse_alternate_scroll", 1007, false, true},
	{"mouse_format_urxvt", 1015, false, false},
	{"mouse_format_sgr_pixels", 1016, false, false},
	{"ignore_keypad_with_numlock", 1035, false, true},
	{"alt_esc_prefix", 1036, false, true},
	{"alt_sends_escape", 1039, false, false},
	{"reverse_wrap_extended", 1045, false, false},
	{"alt_screen", 1047, false, false},
	{"save_cursor", 1048, false, false},
	{"alt_screen_save_cursor_clear_enter", 1049, false, false},
	{"bracketed_paste", 2004, false, false},
	{"synchronized_output", 2026, false, false},
	{"grapheme_cluster", 2027, false, true},
	{"report_color_scheme", 2031, false, false},
	{"report_visibility", 2033, false, false},
	{"in_band_size_reports", 2048, false, false},
	{"kitty_paste_events", 5522, false, false},
}

// Modes answers modes: which screen is shown, and every mode the
// terminal tracks with whether it is on. A mode libghostty doesn't know is
// left out.
func (t *Terminal) Modes() (map[string]any, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, ErrClosed
	}
	screen := "primary"
	if s, err := t.vt.ActiveScreen(); err == nil && s == ghostty.ScreenAlternate {
		screen = "alternate"
	}
	modes := []any{}
	for _, m := range modeTable {
		set, err := t.vt.Mode(ghostty.NewMode(m.number, m.ansi))
		if err != nil {
			continue
		}
		o := map[string]any{"name": m.name, "number": m.number, "set": set}
		if m.ansi {
			o["ansi"] = true
		}
		if m.on {
			o["default"] = true
		}
		modes = append(modes, o)
	}
	return map[string]any{"screen": screen, "modes": modes}, nil
}

// InputMode answers input_mode: the PTY's echo, canonical (line at a time)
// and signal-key settings, which the program in it sets.
func (t *Terminal) InputMode() (map[string]any, error) {
	t.mu.Lock()
	f := t.file
	closed := t.closed
	t.mu.Unlock()
	if closed || f == nil {
		return nil, ErrClosed
	}
	tio, err := unix.IoctlGetTermios(int(f.Fd()), ioctlGetTermios)
	if err != nil {
		return nil, fmt.Errorf("reading the terminal's input mode: %w", err)
	}
	return map[string]any{
		"echo":      tio.Lflag&unix.ECHO != 0,
		"canonical": tio.Lflag&unix.ICANON != 0,
		"signals":   tio.Lflag&unix.ISIG != 0,
	}, nil
}
