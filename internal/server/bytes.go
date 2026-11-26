package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/undefinedopcode/atlantis/internal/model"
	"github.com/undefinedopcode/atlantis/internal/proc"
	"github.com/undefinedopcode/atlantis/internal/term"
)

// Byte streams (rex.data.bytes.v1): uploads into a terminal and downloads
// from it. Each takes a ticket from a terminal method and the same /api/data
// handshake as a terminal stream.
//
// Upload: the client sends the file in binary messages, then an empty one
// ("that's the whole file"). Once every file of its batch is in, the
// terminal is given their paths, pasted, and every stream closes with 1000.
// If any file fails, nothing is typed and nothing is kept: the batch's
// files are deleted and its streams close with an error.
//
// Download: the server sends the file in binary messages, then closes with
// 1000.

const (
	bytesProtocol = "rex.data.bytes.v1"
	chunkSize     = 64 << 10
	maxUpload     = 16 << 30
	// A batch whose other files never come is given up after this.
	batchWait = 10 * time.Minute
	// A stalled upload message.
	uploadIdle = 2 * time.Minute
)

// uploadRoot is where uploads are kept: a private directory per user.
func uploadRoot() string {
	return filepath.Join(os.TempDir(), fmt.Sprintf("atlantis-%d", os.Getuid()), "uploads")
}

// validName is a file name a client may send or receive: not empty, not .
// or .., no separators or NUL.
func validName(n string) bool {
	return n != "" && n != "." && n != ".." && !strings.ContainsAny(n, "/\\\x00") && len(n) <= 255
}

type uploadFile struct {
	batch *uploadBatch
	index int
	name  string
	size  int64
	path  string
}

type uploadBatch struct {
	key   string
	count int
	dir   string
	block *model.Block

	mu      sync.Mutex
	files   map[int]*uploadFile // begun
	done    map[int]bool        // fully received
	failed  error
	settled chan struct{} // closed when the batch succeeds or fails
	timer   *time.Timer
}

func (s *Server) uploadBeginLocked(c *client, v *model.Session, b *model.Block, a object) (any, error) {
	name := str(a, "name")
	if !validName(name) {
		return nil, bad("name must be a file name, without / or \\")
	}
	ref := str(a, "ref")
	if ref == "" {
		return nil, bad("ref is required")
	}
	size, ok := a["size"].(float64)
	if !ok || size < 0 || size > maxUpload || size != float64(int64(size)) {
		return nil, bad("size must be a whole number of bytes, at most 16 GiB")
	}
	count, index := 1, 0
	key := ref
	if batch := str(a, "batch"); batch != "" {
		key = "batch:" + batch
		count, index = intArg(a, "count"), intArg(a, "index")
		if count < 1 || count > 1000 || index < 0 || index >= count {
			return nil, bad("a batch needs count ≥ 1 and 0 ≤ index < count")
		}
	}
	s.sweepLocked()
	if len(s.tickets) >= maxTickets {
		return nil, &apiError{"resource_exhausted", "too many pending data connections"}
	}
	bt := s.batches[key]
	if bt == nil {
		dir := filepath.Join(uploadRoot(), safeDirName(key))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		os.Chmod(filepath.Dir(dir), 0o700)
		os.Chmod(filepath.Dir(filepath.Dir(dir)), 0o700)
		bt = &uploadBatch{key: key, count: count, dir: dir, block: b, files: map[int]*uploadFile{}, done: map[int]bool{},
			settled: make(chan struct{})}
		bt.timer = time.AfterFunc(batchWait, func() { bt.fail(errors.New("the batch was not finished in time")) })
		s.batches[key] = bt
		go func() {
			<-bt.settled
			s.mu.Lock()
			delete(s.batches, key)
			s.mu.Unlock()
		}()
	}
	bt.mu.Lock()
	defer bt.mu.Unlock()
	if bt.count != count || bt.block != b {
		return nil, bad("batch does not match its earlier files")
	}
	if bt.failed != nil {
		return nil, bad("batch failed: " + bt.failed.Error())
	}
	if bt.files[index] != nil {
		return nil, bad("that batch index has begun already")
	}
	f := &uploadFile{batch: bt, index: index, name: name, size: int64(size)}
	bt.files[index] = f
	tok := secret()
	s.tickets[tok] = &ticket{session: v.ID, block: b.ID, principal: c.principal, expires: time.Now().Add(ticketLife),
		kind: "upload", upload: f}
	return object{"ticket": tok, "expires_in_ms": ticketLife.Milliseconds()}, nil
}

func safeDirName(key string) string {
	var b strings.Builder
	for _, r := range key {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func (bt *uploadBatch) fail(err error) {
	bt.mu.Lock()
	defer bt.mu.Unlock()
	if bt.failed != nil || bt.isSettled() {
		return
	}
	bt.failed = err
	bt.timer.Stop()
	os.RemoveAll(bt.dir)
	close(bt.settled)
}

func (bt *uploadBatch) isSettled() bool {
	select {
	case <-bt.settled:
		return true
	default:
		return false
	}
}

// received marks a file in; the last one types every path and settles the
// batch.
func (bt *uploadBatch) received(f *uploadFile) {
	bt.mu.Lock()
	defer bt.mu.Unlock()
	if bt.failed != nil || bt.isSettled() {
		return
	}
	bt.done[f.index] = true
	if len(bt.done) < bt.count {
		return
	}
	var paths []string
	for i := 0; i < bt.count; i++ {
		paths = append(paths, shellQuote(bt.files[i].path))
	}
	t := termOf(bt.block)
	if t == nil {
		bt.failed = errors.New("the block has gone")
	} else if err := t.Paste(strings.Join(paths, " ") + " "); err != nil {
		bt.failed = err
	}
	if bt.failed != nil {
		os.RemoveAll(bt.dir)
	}
	bt.timer.Stop()
	close(bt.settled)
}

// shellQuote quotes a path for a shell, only when it needs it.
func shellQuote(p string) string {
	if p != "" && strings.IndexFunc(p, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+,:@%", r))
	}) < 0 {
		return p
	}
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}

// serveUpload receives one file, then waits for its batch.
func (s *Server) serveUpload(ctx context.Context, conn *websocket.Conn, f *uploadFile) {
	bt := f.batch
	conn.SetReadLimit(chunkSize + 1024)
	err := func() error {
		path := filepath.Join(bt.dir, f.name)
		out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, os.ErrExist) {
			ext := filepath.Ext(f.name)
			path = filepath.Join(bt.dir, strings.TrimSuffix(f.name, ext)+"-"+uuid()+ext)
			out, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		}
		if err != nil {
			return err
		}
		defer out.Close()
		f.path = path
		var n int64
		for {
			rctx, cancel := context.WithTimeout(ctx, uploadIdle)
			kind, data, err := conn.Read(rctx)
			cancel()
			if err != nil {
				return fmt.Errorf("the upload stopped: %w", err)
			}
			if kind != websocket.MessageBinary {
				continue
			}
			if len(data) == 0 {
				break // that's the whole file
			}
			if n += int64(len(data)); n > f.size {
				return fmt.Errorf("more than the %d bytes announced", f.size)
			}
			if _, err := out.Write(data); err != nil {
				return err
			}
		}
		if n != f.size {
			return fmt.Errorf("%d bytes arrived, %d were announced", n, f.size)
		}
		return out.Close()
	}()
	if err != nil {
		s.opts.Logf("upload %s: %v", f.name, err)
		bt.fail(err)
	} else {
		bt.received(f)
	}
	select {
	case <-bt.settled:
	case <-ctx.Done():
		return
	}
	bt.mu.Lock()
	failed := bt.failed
	bt.mu.Unlock()
	if failed != nil {
		conn.Close(websocket.StatusInternalError, truncate("nothing was kept: "+failed.Error()))
		return
	}
	conn.Close(websocket.StatusNormalClosure, "")
}

func truncate(s string) string {
	if len(s) > 120 { // a close reason fits in 123 bytes
		return s[:120]
	}
	return s
}

func (s *Server) downloadBeginLocked(c *client, v *model.Session, b *model.Block, a object) (any, error) {
	t := termOf(b)
	p := str(a, "path")
	if p == "" {
		return nil, bad("path is required")
	}
	if strings.HasPrefix(p, "~/") || p == "~" {
		home, _ := os.UserHomeDir()
		p = filepath.Join(home, strings.TrimPrefix(p, "~"))
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(blockDir(t), p)
	}
	fi, err := os.Stat(p)
	if err != nil {
		return nil, missing(fmt.Sprintf("%s: %v", p, errors.Unwrap(err)))
	}
	if !fi.Mode().IsRegular() {
		return nil, bad(p + " is not a regular file")
	}
	name := filepath.Base(p)
	if !validName(name) {
		return nil, bad("that file can't be named for a download")
	}
	// As Rex replies: the absolute path, its name, size and modification
	// time, and a version for caching; a client whose copy has that
	// version (if_none_match) gets not_modified and no ticket.
	out := object{"path": p, "name": name, "size": fi.Size(),
		"modified_at": fi.ModTime().UTC().Format(time.RFC3339Nano), "version": fileVersion(p, fi)}
	if inm := str(a, "if_none_match"); inm != "" && inm == out["version"] {
		out["not_modified"] = true
		return out, nil
	}
	s.sweepLocked()
	if len(s.tickets) >= maxTickets {
		return nil, &apiError{"resource_exhausted", "too many pending data connections"}
	}
	tok := secret()
	s.tickets[tok] = &ticket{session: v.ID, block: b.ID, principal: c.principal, expires: time.Now().Add(ticketLife),
		kind: "download", download: p}
	out["ticket"], out["expires_in_ms"] = tok, ticketLife.Milliseconds()
	return out, nil
}

// fileVersion changes whenever a file's contents may have: it covers the
// path, size and modification time.
func fileVersion(path string, fi os.FileInfo) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d\x00%d", path, fi.Size(), fi.ModTime().UnixNano())))
	return hex.EncodeToString(sum[:12])
}

// blockDir is where a block's relative paths start: its foreground
// program's directory, else its reported pwd, else home.
func blockDir(t *term.Terminal) string {
	if t != nil {
		if fg := t.Foreground(); fg > 0 {
			if d := proc.Cwd(fg); d != "" {
				return d
			}
		}
		if pwd := t.Pwd(); pwd != "" {
			if i := strings.Index(pwd, "://"); i >= 0 {
				rest := pwd[i+3:]
				if j := strings.IndexByte(rest, '/'); j >= 0 {
					return rest[j:]
				}
			} else {
				return pwd
			}
		}
	}
	home, _ := os.UserHomeDir()
	return home
}

func (s *Server) serveDownload(ctx context.Context, conn *websocket.Conn, path string) {
	f, err := os.Open(path)
	if err != nil {
		conn.Close(websocket.StatusInternalError, truncate(err.Error()))
		return
	}
	defer f.Close()
	buf := make([]byte, chunkSize)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			if werr := conn.Write(ctx, websocket.MessageBinary, buf[:n]); werr != nil {
				return
			}
		}
		if err == io.EOF {
			conn.Close(websocket.StatusNormalClosure, "")
			return
		}
		if err != nil {
			conn.Close(websocket.StatusInternalError, truncate(err.Error()))
			return
		}
	}
}

// bytesWelcome is the 32-byte WELCOME, as for a terminal stream: a token
// (not resumable here) and a non-zero nonce.
func bytesWelcome() []byte {
	w := make([]byte, 32)
	w[0] = 0x81
	rand.Read(w[1:17])
	for binary.LittleEndian.Uint64(w[24:]) == 0 {
		rand.Read(w[24:])
	}
	return w
}
