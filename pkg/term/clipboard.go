package term

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	ghostty "go.mitchellh.com/libghostty"
)

// Clipboard writes (OSC 52, decoded by libghostty): what a program copies,
// for clients to put on their own clipboards. As tuxosaurus has Rex's:
//
//   - text/plain only; an empty write stores nothing.
//   - Each write gets an id (1, 2, … per terminal) and a block event,
//     clipboard_written {id, bytes?, text?}: the text itself if it is small
//     enough (48 KiB, escaped), else read it with clipboard_read.
//   - The last four writes are kept, each for a minute, 16 MiB in all; in
//     memory only, never on disk.
//   - clipboard_read {id?, offset?, max_bytes?}: a write (the latest if no
//     id) in chunks: {id, data, total, eof}. A chunk is whole characters
//     and fits max_bytes (48 KiB by default) once escaped as JSON.

const (
	clipKeep      = 4
	clipFor       = time.Minute
	clipMaxTotal  = 16 << 20
	clipEventText = 0xc000
	clipMaxChunk  = 0xf0000
)

type clipWrite struct {
	id      uint64
	text    string
	created time.Time
}

// ClipboardError is a clipboard_read failure: NotFound, or bad input.
type ClipboardError struct {
	NotFound bool
	Msg      string
}

func (e *ClipboardError) Error() string { return e.Msg }

// pruneClipLocked keeps the newest writes within the limits.
func (t *Terminal) pruneClipLocked(now time.Time) {
	first, total := len(t.clip), 0
	for i := len(t.clip) - 1; i >= 0; i-- {
		w := t.clip[i]
		if now.Sub(w.created) >= clipFor || len(t.clip)-i > clipKeep || total+len(w.text) > clipMaxTotal {
			break
		}
		total += len(w.text)
		first = i
	}
	if first > 0 {
		t.clip = append([]clipWrite(nil), t.clip[first:]...)
	}
}

// onClipboardWrite: called by libghostty with t.mu held (from VTWrite).
func (t *Terminal) onClipboardWrite(_ *ghostty.Terminal, req ghostty.ClipboardWrite) ghostty.ClipboardWriteReply {
	for _, c := range req.Contents {
		mime := strings.ToLower(c.MIME)
		if mime != "text/plain" && !strings.HasPrefix(mime, "text/plain;") {
			continue
		}
		if len(c.Data) > clipMaxTotal {
			return ghostty.ClipboardWriteReply{Result: ghostty.ClipboardWriteIOError}
		}
		now := time.Now()
		t.clipID++
		w := clipWrite{id: t.clipID, text: string(c.Data), created: now}
		t.clip = append(t.clip, w)
		t.pruneClipLocked(now)
		ev := map[string]any{"id": w.id}
		if len(w.text) > 0 {
			ev["bytes"] = len(w.text)
			if len(w.text) <= clipEventText {
				ev["text"] = w.text
				if data, _ := json.Marshal(ev); len(data) > clipEventText {
					delete(ev, "text")
				}
			}
		}
		t.pending = append(t.pending, Event{"clipboard_written", ev})
		return ghostty.ClipboardWriteReply{Result: ghostty.ClipboardWriteSuccess}
	}
	return ghostty.ClipboardWriteReply{Result: ghostty.ClipboardWriteUnsupported}
}

// ClipboardRead answers clipboard_read.
func (t *Terminal) ClipboardRead(id uint64, offset, maxBytes int) (map[string]any, error) {
	if offset < 0 {
		return nil, &ClipboardError{Msg: fmt.Sprintf("offset %d is negative", offset)}
	}
	if maxBytes < 0 {
		return nil, &ClipboardError{Msg: fmt.Sprintf("max_bytes %d is negative", maxBytes)}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneClipLocked(time.Now())
	var w *clipWrite
	for i := len(t.clip) - 1; i >= 0; i-- {
		if id == 0 || t.clip[i].id == id {
			w = &t.clip[i]
			break
		}
	}
	if w == nil {
		if id == 0 {
			return nil, &ClipboardError{NotFound: true, Msg: "no clipboard write is kept"}
		}
		return nil, &ClipboardError{NotFound: true, Msg: fmt.Sprintf("no clipboard write %d (kept: the last %d, for a minute)", id, clipKeep)}
	}
	return readChunk(w.id, w.text, offset, maxBytes), nil
}

// readChunk: a part of text, as clipboard_read and blob_read reply.
func readChunk(id uint64, text string, offset, maxBytes int) map[string]any {
	if maxBytes == 0 {
		maxBytes = clipEventText
	}
	maxBytes = min(maxBytes, clipMaxChunk)
	offset = min(offset, len(text))
	end := offset + min(max(4, maxBytes), len(text)-offset)
	chunk := text[offset:end]
	n := jsonPrefix(chunk, maxBytes)
	return map[string]any{"id": id, "data": chunk[:n], "total": len(text), "eof": offset+n == len(text)}
}

// jsonPrefix: how much of text, in whole characters, fits budget bytes once
// escaped as a JSON string (as Go escapes it); at least one character.
func jsonPrefix(text string, budget int) int {
	used, n := 0, 0
	for n < len(text) && utf8.FullRuneInString(text[n:]) {
		r, width := utf8.DecodeRuneInString(text[n:])
		cost := width
		switch {
		case r == '"' || r == '\\' || r == '\n' || r == '\r' || r == '\b' || r == '\f' || r == '\t':
			cost = 2
		case r == '<' || r == '>' || r == '&' || r == ' ' || r == ' ' || r < 0x20:
			cost = 6
		case r == utf8.RuneError && width == 1:
			cost = 6 // �
		}
		if used+cost > budget {
			if n == 0 {
				return width
			}
			break
		}
		used += cost
		n += width
	}
	return n
}
