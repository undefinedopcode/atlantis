package term

// Default colour queries no theme answers.
//
// Programs ask for the default foreground, background and cursor colours
// with OSC 10, 11 and 12 ("ESC ] 11 ; ? ST"; "ESC ] 10 ; ? ; ? ST" asks
// for 10 and 11). libghostty answers from the colours a client's theme
// set (theme.go), and stays silent for one no theme set, though it always
// answers palette queries (OSC 4) from its default palette. Programs that
// wait for an answer then time out, or decide the terminal can't say.
//
// So for a colour no theme set, the terminal answers itself, with the
// default palette's own background and foreground (Tomorrow Night's,
// palette 0 and 7), which agree with the palette it reports and with the
// dark colour scheme it reports without a theme. The answer goes in at
// the query's place in the output, so replies keep their order.

import (
	"fmt"

	ghostty "go.mitchellh.com/libghostty"
)

// The colours a terminal without a theme reports.
var (
	defaultForeground = ghostty.ColorRGB{R: 0xc5, G: 0xc8, B: 0xc6}
	defaultBackground = ghostty.ColorRGB{R: 0x1d, G: 0x1f, B: 0x21}
)

// colorQueryScanner finds OSC 10/11/12 queries in program output, across
// reads. It passes everything through; it only says where a query ends.
type colorQueryScanner struct {
	state uint8
	num   int   // the OSC number, then the colour being asked for
	asked []int // colours the query in progress asks for
}

const (
	cqText  = iota
	cqEsc   // ESC
	cqNum   // ESC ] digits
	cqWant  // ... ; (a '?' must come)
	cqAsked // ... ; ?  (';' asks for the next colour; BEL or ST ends)
	cqST    // ... ESC (a '\' ends)
)

// next gives how many bytes of data come up to the end of the next
// complete query, and the colours it asks for; with no query ending in
// data, len(data) and nil.
func (sc *colorQueryScanner) next(data []byte) (n int, asked []int, st bool) {
	for i, b := range data {
		switch sc.state {
		case cqText:
			if b == 0x1b {
				sc.state = cqEsc
			}
		case cqEsc:
			switch b {
			case ']':
				sc.state, sc.num, sc.asked = cqNum, 0, sc.asked[:0]
			case 0x1b:
			default:
				sc.state = cqText
			}
		case cqNum:
			switch {
			case b >= '0' && b <= '9' && sc.num < 100:
				sc.num = sc.num*10 + int(b-'0')
			case b == ';' && sc.num >= 10 && sc.num <= 12:
				sc.state = cqWant
			default:
				sc.abort(b)
			}
		case cqWant:
			if b != '?' {
				sc.abort(b)
				continue
			}
			sc.asked = append(sc.asked, sc.num)
			sc.state = cqAsked
		case cqAsked:
			switch b {
			case ';':
				sc.num++
				sc.state = cqWant
			case 0x07:
				sc.state = cqText
				return i + 1, sc.asked, false
			case 0x1b:
				sc.state = cqST
			default:
				sc.abort(b)
			}
		case cqST:
			if b == '\\' {
				sc.state = cqText
				return i + 1, sc.asked, true
			}
			sc.abort(b)
		}
	}
	return len(data), nil, false
}

// abort leaves a sequence that isn't a query; an ESC may start another.
func (sc *colorQueryScanner) abort(b byte) {
	sc.state = cqText
	if b == 0x1b {
		sc.state = cqEsc
	}
}

// colorReply answers queries for colours 10 to 12 that no theme set
// (OSC 12, the cursor, falls back to the foreground, as libghostty does).
func (t *Terminal) colorReply(asked []int, st bool) []byte {
	th := t.theme
	if th == nil {
		th = &Theme{}
	}
	end := "\x07"
	if st {
		end = "\x1b\\"
	}
	var out []byte
	for _, n := range asked {
		var c ghostty.ColorRGB
		switch {
		case n == 10 && th.Foreground == "", n == 12 && th.Cursor == "" && th.Foreground == "":
			c = defaultForeground
		case n == 11 && th.Background == "":
			c = defaultBackground
		default:
			continue // set: libghostty answers
		}
		out = fmt.Appendf(out, "\x1b]%d;rgb:%02x%02x/%02x%02x/%02x%02x%s", n, c.R, c.R, c.G, c.G, c.B, c.B, end)
	}
	return out
}

// vtWriteLocked gives out to libghostty, answering colour queries no
// theme answers where they end.
func (t *Terminal) vtWriteLocked(out []byte) {
	for len(out) > 0 {
		n, asked, st := t.colors.next(out)
		t.vt.VTWrite(out[:n])
		if len(asked) > 0 {
			t.in.write(t.colorReply(asked, st))
		}
		out = out[n:]
	}
}
