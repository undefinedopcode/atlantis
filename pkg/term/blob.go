package term

import (
	"fmt"
	"time"
)

// Results too large for one reply (Rex API: com.superlogical.terminal
// blob_read), such as format's output past max_bytes: kept, numbered 1, 2, …
// per terminal, for about five minutes, and read in parts as clipboard
// writes are (readChunk). The last blobKeep, blobMaxTotal bytes in all; in
// memory only.

const (
	blobFor      = 5 * time.Minute
	blobKeep     = 8
	blobMaxTotal = 64 << 20
	// MaxChunk is the most bytes of a part, escaped as JSON: max_bytes
	// above it is lowered to it.
	MaxChunk = clipMaxChunk
)

func (t *Terminal) pruneBlobsLocked(now time.Time) {
	first, total := len(t.blobs), 0
	for i := len(t.blobs) - 1; i >= 0; i-- {
		b := t.blobs[i]
		if now.Sub(b.created) >= blobFor || len(t.blobs)-i > blobKeep || total+len(b.text) > blobMaxTotal {
			break
		}
		total += len(b.text)
		first = i
	}
	if first > 0 {
		t.blobs = append([]clipWrite(nil), t.blobs[first:]...)
	}
}

// KeepBlob keeps a result for blob_read, and gives its id.
func (t *Terminal) KeepBlob(text string) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	t.blobID++
	t.blobs = append(t.blobs, clipWrite{id: t.blobID, text: text, created: now})
	t.pruneBlobsLocked(now)
	return t.blobID
}

// BlobRead answers blob_read: a part of a kept result (the newest if id is
// 0), as {id, data, total, eof}.
func (t *Terminal) BlobRead(id uint64, offset, maxBytes int) (map[string]any, error) {
	if offset < 0 {
		return nil, &ClipboardError{Msg: fmt.Sprintf("offset %d is negative", offset)}
	}
	if maxBytes < 0 {
		return nil, &ClipboardError{Msg: fmt.Sprintf("max_bytes %d is negative", maxBytes)}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneBlobsLocked(time.Now())
	for i := len(t.blobs) - 1; i >= 0; i-- {
		if b := t.blobs[i]; id == 0 || b.id == id {
			return readChunk(b.id, b.text, offset, maxBytes), nil
		}
	}
	if id == 0 {
		return nil, &ClipboardError{NotFound: true, Msg: "no result is kept"}
	}
	return nil, &ClipboardError{NotFound: true, Msg: fmt.Sprintf("no result %d (results are kept about five minutes)", id)}
}

// FitsJSON: text, escaped as a JSON string, fits budget bytes (budget
// being larger than any one character's escape).
func FitsJSON(text string, budget int) bool { return jsonPrefix(text, budget) == len(text) }

// JSONPrefix: how much of text, in whole characters, fits budget bytes
// escaped as a JSON string; at least one character.
func JSONPrefix(text string, budget int) int { return jsonPrefix(text, budget) }
