package term

import (
	"cmp"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	ghostty "go.mitchellh.com/libghostty"
)

// Theme is a block's colours, as a client set them: "#rrggbb" strings, and
// palette entries "<index>=#rrggbb". Programs that ask (OSC 4/10/11/12, the
// colour-scheme report) are answered from it, and streams carry it as theme
// metadata.
type Theme struct {
	Foreground string
	Background string
	Cursor     string
	Palette    []string
	Scheme     string // "light" or "dark"; from the background if not given
}

func parseColor(name, v string) (*ghostty.ColorRGB, string, error) {
	if v == "" || v == "default" {
		return nil, "", nil
	}
	rgb, err := hex.DecodeString(strings.TrimPrefix(v, "#"))
	if err != nil || len(rgb) != 3 {
		return nil, "", inputErr("%s colour %q must be #rrggbb", name, v)
	}
	return &ghostty.ColorRGB{R: rgb[0], G: rgb[1], B: rgb[2]}, "#" + hex.EncodeToString(rgb), nil
}

// themeSpec: a theme as asked for, ready to apply.
type themeSpec struct {
	th          Theme
	fg, bg, cur *ghostty.ColorRGB
	palette     ghostty.Palette
	seq         uint64 // when it was asked for, to find the latest
}

// SetTheme asks for a theme for a client (omitted colours go back to the
// defaults): {foreground?, background?, cursor?, palette?:["i=#rrggbb"],
// scheme?}. As with Resize, it applies at once if the client owns the
// terminal or no client does, and otherwise when the client becomes the
// owner. A terminal that passes to no one takes the latest theme asked for.
func (t *Terminal) SetTheme(clientID string, a map[string]any) error {
	spec, err := parseTheme(a)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return ErrClosed
	}
	if t.themes == nil {
		t.themes = map[string]*themeSpec{}
	}
	t.themeSeq++
	spec.seq = t.themeSeq
	t.themes[clientID] = spec
	if t.owner != "" && t.owner != clientID {
		return nil
	}
	return t.applyThemeLocked(spec)
}

func parseTheme(a map[string]any) (*themeSpec, error) {
	var th Theme
	fg, fgs, err := parseColor("foreground", str(a, "foreground"))
	if err != nil {
		return nil, err
	}
	bg, bgs, err := parseColor("background", str(a, "background"))
	if err != nil {
		return nil, err
	}
	cur, curs, err := parseColor("cursor", str(a, "cursor"))
	if err != nil {
		return nil, err
	}
	th.Foreground, th.Background, th.Cursor = fgs, bgs, curs
	palette := ghostty.DefaultPalette()
	if raw, ok := a["palette"]; ok && raw != nil {
		entries, ok := raw.([]any)
		if !ok {
			return nil, inputErr("palette must be an array")
		}
		for _, e := range entries {
			s, _ := e.(string)
			idx, col, found := strings.Cut(s, "=")
			i, err := strconv.Atoi(idx)
			if !found || err != nil || i < 0 || i > 255 {
				return nil, inputErr("palette entries must be <0-255>=#rrggbb")
			}
			c, cs, err := parseColor("palette", col)
			if err != nil || c == nil {
				return nil, inputErr("palette entries must be <0-255>=#rrggbb")
			}
			palette[i] = *c
			th.Palette = append(th.Palette, strconv.Itoa(i)+"="+cs)
		}
	}
	switch th.Scheme = str(a, "scheme"); th.Scheme {
	case "light", "dark":
	case "":
		th.Scheme = "dark"
		if bg != nil && 0.299*float64(bg.R)+0.587*float64(bg.G)+0.114*float64(bg.B) >= 128 {
			th.Scheme = "light"
		}
	default:
		return nil, inputErr("scheme must be light or dark")
	}

	return &themeSpec{th: th, fg: fg, bg: bg, cur: cur, palette: palette}, nil
}

func (t *Terminal) applyThemeLocked(spec *themeSpec) error {
	palette := spec.palette
	for _, err := range []error{t.vt.SetColorForeground(spec.fg), t.vt.SetColorBackground(spec.bg),
		t.vt.SetColorCursor(spec.cur), t.vt.SetColorPalette(&palette)} {
		if err != nil {
			return err
		}
	}
	was := t.theme
	th := spec.th
	t.theme = &th
	for s := range t.streams {
		s.append(t.themeMarker(s.Nonce))
	}
	if !sameColours(was, &th) {
		now, _ := t.colorScheme()
		t.reportSchemeLocked(now)
	}
	return nil
}

// sameColours reports whether two themes (nil: none) look the same.
func sameColours(a, b *Theme) bool {
	if a == nil || b == nil {
		a, b = cmp.Or(a, &Theme{}), cmp.Or(b, &Theme{})
	}
	return a.Foreground == b.Foreground && a.Background == b.Background && a.Cursor == b.Cursor &&
		a.Scheme == b.Scheme && slices.Equal(a.Palette, b.Palette)
}

// reportSchemeLocked tells a program that asked (mode 2031) that the
// colours changed: CSI ? 997 ; 1 n if they're dark now, 2 if light. Where
// Ghostty and kitty report only a turn between light and dark, any change
// is reported, so that a program following the colours can ask again.
func (t *Terminal) reportSchemeLocked(cs ghostty.ColorScheme) {
	if on, err := t.vt.Mode(ghostty.NewMode(2031, false)); err != nil || !on {
		return
	}
	n := 1
	if cs == ghostty.ColorSchemeLight {
		n = 2
	}
	t.in.write(fmt.Appendf(nil, "\x1b[?997;%dn", n))
}

func (t *Terminal) themeMarker(nonce uint64) []byte {
	th := t.theme
	or := func(v string) string {
		if v == "" {
			return "default"
		}
		return v
	}
	palette := th.Palette
	if palette == nil {
		palette = []string{}
	}
	return marker(nonce, map[string]any{"type": "theme", "foreground": or(th.Foreground), "background": or(th.Background),
		"cursor": or(th.Cursor), "palette": palette})
}

func (t *Terminal) colorScheme() (ghostty.ColorScheme, bool) {
	if t.theme != nil && t.theme.Scheme == "light" {
		return ghostty.ColorSchemeLight, true
	}
	return ghostty.ColorSchemeDark, true
}

// latestThemeLocked is the theme asked for last, by a client still here.
func (t *Terminal) latestThemeLocked() *themeSpec {
	var latest *themeSpec
	for _, th := range t.themes {
		if latest == nil || th.seq > latest.seq {
			latest = th
		}
	}
	return latest
}
