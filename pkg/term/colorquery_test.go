package term

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// queries runs data through a scanner split at at, giving each query
// found as "n,n;st" or "n;bel" and where it ended.
func queries(data []byte, at int) []string {
	var sc colorQueryScanner
	var got []string
	pos := 0
	for _, part := range [][]byte{data[:at], data[at:]} {
		for len(part) > 0 {
			n, asked, st := sc.next(part)
			pos += n
			if asked != nil {
				end := "bel"
				if st {
					end = "st"
				}
				got = append(got, fmt.Sprintf("%s;%s@%d", strings.Trim(fmt.Sprint(asked), "[]"), end, pos))
			}
			part = part[n:]
		}
	}
	return got
}

func TestColorQueryScanner(t *testing.T) {
	data := []byte("a\x1b]11;?\x1b\\b\x1b]10;?\x07\x1b]10;?;?\x1b\\" +
		"\x1b]11;rgb:00/00/00\x1b\\\x1b]4;1;?\x07\x1b]1;?\x07\x1b]110\x07\x1b\x1b]12;?\x07\x1b[c")
	want := []string{"11;st@9", "10;bel@17", "10 11;st@27", "12;bel@74"}
	for at := 0; at <= len(data); at++ {
		if got := queries(data, at); !reflect.DeepEqual(got, want) {
			t.Fatalf("split at %d: %v, want %v", at, got, want)
		}
	}
}

func TestColorReply(t *testing.T) {
	tm := &Terminal{}
	got := string(tm.colorReply([]int{10, 11, 12}, true))
	want := "\x1b]10;rgb:c5c5/c8c8/c6c6\x1b\\\x1b]11;rgb:1d1d/1f1f/2121\x1b\\\x1b]12;rgb:c5c5/c8c8/c6c6\x1b\\"
	if got != want {
		t.Fatalf("%q", got)
	}
	// A theme's colours are libghostty's to answer.
	tm.theme = &Theme{Foreground: "#ffffff"}
	if got := string(tm.colorReply([]int{10, 11, 12}, false)); got != "\x1b]11;rgb:1d1d/1f1f/2121\x07" {
		t.Fatalf("%q", got)
	}
}

// TestColorQueriesAnswered: a program asking for its colours gets every
// answer, in order, with and without a theme.
func TestColorQueriesAnswered(t *testing.T) {
	ask := `stty raw -echo; printf '\033]10;?\033\\\033]4;1;?\033\\\033]11;?\007\033[c'; ` +
		`IFS= read -r -t 1 -N 400 r; printf '%s' "$r" | od -An -c | tr -d ' \n'; printf '\n'; sleep 5`
	for _, tc := range []struct {
		theme map[string]any
		want  string
	}{
		{nil, `033]10;rgb:c5c5/c8c8/c6c6033\033]4;1;rgb:cccc/6666/6666033\033]11;rgb:1d1d/1f1f/2121\a033[?62;22c`},
		{map[string]any{"background": "#102030"},
			`033]10;rgb:c5c5/c8c8/c6c6033\033]4;1;rgb:cccc/6666/6666033\033]11;rgb:1010/2020/3030\a033[?62;22c`},
	} {
		tm := run(t, "bash", "-c", ask)
		if tc.theme != nil {
			if err := tm.SetTheme("client:a", tc.theme); err != nil {
				t.Fatal(err)
			}
		}
		tm.Run()
		s, err := tm.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		got := collect(t, s, "22c")
		if !bytes.Contains(got, []byte(tc.want)) {
			t.Fatalf("theme %v: no %s in\n%q", tc.theme, tc.want, got)
		}
	}
}

// A terminal a client made without a theme (as the CLI's are) takes the
// colours another client asked for once it passes to no one.
func TestThemeWhenOwnerLeaves(t *testing.T) {
	tm := run(t, "sh", "-c", "sleep 0.5; printf '\\033]11;?\\033\\\\'; cat")
	tm.Run()
	s, _ := tm.OpenStream()
	tm.SetOwner("client:cli")
	if err := tm.SetTheme("client:app", map[string]any{"background": "#102030"}); err != nil {
		t.Fatal(err)
	}
	tm.SetOwner("")
	collect(t, s, "rgb:1010/2020/3030")
}

// A program that asked (mode 2031) is told when the theme's colours change,
// with whether they're light or dark now, and not when they stay the same.
func TestSchemeReport(t *testing.T) {
	tm := run(t, "sh", "-c", "stty raw -echo; printf '\\033[?2031h'; cat -v")
	tm.Run()
	s, _ := tm.OpenStream()
	time.Sleep(300 * time.Millisecond)
	for _, bg := range []string{"#fbf3db", "#fbf3db", "#fdf6e3", "#103c48"} { // light, the same, another light, dark
		if err := tm.SetTheme("client:a", map[string]any{"background": bg}); err != nil {
			t.Fatal(err)
		}
	}
	got := string(collect(t, s, "^[[?997;1n"))
	if strings.Count(got, "997") != 3 || !strings.Contains(got, "^[[?997;2n^[[?997;2n^[[?997;1n") {
		t.Fatalf("reports: %q", got)
	}
}
