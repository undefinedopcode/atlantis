package server

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"

	"github.com/undefinedopcode/atlantis/internal/model"
)

// The fs block (Rex API revision 23): copies trees of files to and from a
// client, as `rex cp` does. It has no view; a client creates it detached
// with session.new_block and closes it when done. Its one option,
// working_dir, is where relative paths start (default: home). It doesn't
// limit what can be reached: whatever the server's user can.
//
// Both methods check what they can, then give a ticket for a
// rex.data.bytes.v1 stream that carries a plain PAX tar. Each side of the
// stream ends its output with an empty binary message. The stream ends with
// close 1000 for ok, 4006 when the tar breaks a rule (policy), and 1011
// when the files can't be read or written (internal; atlantis uses it for a
// full disk too). A transfer is one stream and can't be resumed.

const (
	fsCreator = "com.superlogical.fs"
	fsFlavor  = "com.superlogical.fs.fs"

	// A block holds at most this many transfers whose stream hasn't opened.
	maxFSWaiting = 16
	// An upload must leave this much room on the destination's filesystem.
	fsSpare = 2 << 30

	statusPolicy   websocket.StatusCode = 4006
	reasonPolicy                        = "data stream broke a rule"
	reasonInternal                      = "data provider failed"
)

type fsBlock struct {
	dir string // working_dir, absolute

	mu      sync.Mutex
	waiting int
}

func fsOf(b *model.Block) *fsBlock {
	f, _ := b.Impl.(*fsBlock)
	return f
}

// newFSBlock is the factory's fs block.
func (s *Server) newFSBlock(spec model.BlockSpec) (*model.Block, error) {
	if s.opts.NoFS {
		return nil, bad("unknown block flavor " + spec.Flavor)
	}
	home, _ := os.UserHomeDir()
	dir := home
	if v, ok := spec.Options["working_dir"].(string); ok && v != "" {
		p, err := expandHome(v)
		if err != nil || !filepath.IsAbs(p) {
			return nil, bad("working_dir must be an absolute path or start with ~")
		}
		dir = p
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return nil, bad("working_dir " + dir + " is not a directory")
	}
	b := &model.Block{ID: model.NewID("block"), Label: spec.Label, Flavor: fsFlavor, Creator: fsCreator,
		Impl: &fsBlock{dir: filepath.Clean(dir)}}
	if b.Label == "" {
		b.Label = "fs"
	}
	return b, nil
}

// fsCreatorEntry is the block's entry in block_creator.list.
func (s *Server) fsCreatorEntry() object {
	methods := object{}
	for _, m := range []string{"upload_begin", "download_begin"} {
		methods[m] = object{"input_schema": object{"type": "object"}, "output_schema": object{"type": "object"}}
	}
	return object{"name": fsCreator, "title": "Files", "host_id": s.hostID,
		"description": "Copies trees of files to and from a client, as rex cp does.",
		"api":         object{"methods": methods, "events": object{}},
		"flavors": []any{object{"name": "fs", "flavor": fsFlavor, "title": "Files",
			"description": "Created detached; it has no view."}}}
}

func expandHome(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, p[1:]), nil
	}
	return p, nil
}

// resolve: absolute, from ~, or from the working directory.
func (f *fsBlock) resolve(p string) (string, error) {
	p, err := expandHome(p)
	if err != nil {
		return "", err
	}
	if p == "" {
		return f.dir, nil
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(f.dir, p)
	}
	return p, nil
}

var refUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func checkRef(ref, prefix string) error {
	id, ok := strings.CutPrefix(ref, prefix)
	if !ok {
		return bad(fmt.Sprintf("ref %q does not start with %q", ref, prefix))
	}
	if !refUUID.MatchString(id) {
		return bad(fmt.Sprintf("ref %q: what follows %q must be a UUID in lower-case canonical form", ref, prefix))
	}
	return nil
}

// fsMethod runs one of the block's methods.
func (s *Server) fsMethod(c *client, v *model.Session, b *model.Block, name string, a object) (any, error) {
	f := fsOf(b)
	switch name {
	case "upload_begin":
		return s.fsUploadBeginLocked(c, v, b, f, a)
	case "download_begin":
		return s.fsDownloadBeginLocked(c, v, b, f, a)
	}
	return nil, &apiError{"method_not_found", "method not implemented: " + fsCreator + "." + name}
}

// reserve takes one of the block's waiting places, for a ticket.
func (f *fsBlock) reserve() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.waiting >= maxFSWaiting {
		return &apiError{"conflict", fmt.Sprintf("the block already has %d transfers waiting", maxFSWaiting)}
	}
	f.waiting++
	return nil
}

// release gives a waiting place back: the stream opened, or never will.
func (f *fsBlock) release() {
	f.mu.Lock()
	f.waiting--
	f.mu.Unlock()
}

// ---- upload_begin -----------------------------------------------------------

type fsUpload struct {
	block                *fsBlock
	dest                 string // an existing directory (into) or the path the one entry takes
	into                 bool
	roots, entries, size int64
}

func wholeArg(a object, k string) (int64, bool) {
	f, ok := a[k].(float64)
	if !ok || f < 0 || f != float64(int64(f)) {
		return 0, false
	}
	return int64(f), true
}

func (s *Server) fsUploadBeginLocked(c *client, v *model.Session, b *model.Block, f *fsBlock, a object) (any, error) {
	if err := checkRef(str(a, "ref"), "upload:"); err != nil {
		return nil, err
	}
	roots, ok1 := wholeArg(a, "roots")
	entries, ok2 := wholeArg(a, "entries")
	size, ok3 := wholeArg(a, "size")
	if !ok1 || !ok2 || !ok3 {
		return nil, bad("roots, entries and size must be whole numbers")
	}
	if roots < 1 || entries < roots {
		return nil, bad(fmt.Sprintf("roots %d, entries %d and size %d do not describe a tar with something in it",
			roots, entries, size))
	}
	raw := str(a, "path")
	p, err := f.resolve(raw)
	if err != nil {
		return nil, bad(err.Error())
	}
	mustBeDir := raw != "" && (strings.HasSuffix(raw, "/") || strings.HasSuffix(raw, string(filepath.Separator)))
	p = filepath.Clean(p)
	u := &fsUpload{block: f, dest: p, roots: roots, entries: entries, size: size}
	fi, err := os.Stat(p)
	switch {
	case err == nil && fi.IsDir():
		u.into = true
	case err == nil:
		if mustBeDir {
			return nil, bad(p + ": is not a directory")
		}
		if roots != 1 {
			return nil, bad(fmt.Sprintf("%s: is not a directory, and %d sources cannot share one name", p, roots))
		}
	case errors.Is(err, fs.ErrNotExist):
		if mustBeDir {
			return nil, missing("not found: " + p + ": no such directory")
		}
		parent := filepath.Dir(p)
		pi, perr := os.Stat(parent)
		if perr != nil {
			return nil, missing("not found: " + perr.Error())
		}
		if !pi.IsDir() {
			return nil, bad(parent + ": is not a directory")
		}
		if roots != 1 {
			return nil, bad(fmt.Sprintf("%s: is not a directory, and %d sources cannot share one name", p, roots))
		}
	default:
		return nil, bad(err.Error())
	}
	// Where the files will be written: the directory itself, or the one
	// that holds the new name.
	where := p
	if !u.into {
		where = filepath.Dir(p)
	}
	if syscall.Access(where, 2 /* W_OK */) != nil {
		return nil, bad(where + ": the server may not write there")
	}
	var st syscall.Statfs_t
	if syscall.Statfs(where, &st) == nil {
		free := int64(st.Bavail) * int64(st.Bsize)
		if size > free-fsSpare {
			return nil, &apiError{"too_large", fmt.Sprintf("too large: the upload needs %d bytes and must leave %d free, but %s has %d free",
				size, int64(fsSpare), where, free)}
		}
	}
	s.sweepLocked()
	if len(s.tickets) >= maxTickets {
		return nil, &apiError{"resource_exhausted", "too many pending data connections"}
	}
	if err := f.reserve(); err != nil {
		return nil, err
	}
	tok := secret()
	s.tickets[tok] = &ticket{session: v.ID, block: b.ID, principal: c.principal, expires: time.Now().Add(ticketLife),
		kind: "fs-upload", fsUp: u}
	return object{"ticket": tok, "expires_in_ms": ticketLife.Milliseconds(), "path": p}, nil
}

// ---- the upload stream ------------------------------------------------------

// policyError: the tar broke a rule (close 4006).
type policyError struct{ msg string }

func (e *policyError) Error() string { return e.msg }

func policyf(format string, a ...any) error { return &policyError{fmt.Sprintf(format, a...)} }

// tailReader remembers the last 1024 bytes read through it, to tell a tar
// with its end marker from one cut off between two entries.
type tailReader struct {
	r    io.Reader
	tail []byte
}

func (t *tailReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	t.tail = append(t.tail, p[:n]...)
	if len(t.tail) > 1024 {
		t.tail = t.tail[len(t.tail)-1024:]
	}
	return n, err
}

func (t *tailReader) endMarker() bool {
	if len(t.tail) < 1024 {
		return false
	}
	for _, c := range t.tail {
		if c != 0 {
			return false
		}
	}
	return true
}

func (s *Server) serveFSUpload(ctx context.Context, conn *websocket.Conn, u *fsUpload) {
	conn.SetReadLimit(4 << 20)
	// The block sends nothing: its output ends at once.
	if conn.Write(ctx, websocket.MessageBinary, nil) != nil {
		return
	}
	where := u.dest
	if !u.into {
		where = filepath.Dir(u.dest)
	}
	stage, err := os.MkdirTemp(where, ".rex-upload-")
	if err != nil {
		s.opts.Logf("fs upload to %s: %v", u.dest, err)
		conn.Close(websocket.StatusInternalError, reasonInternal)
		return
	}
	defer os.RemoveAll(stage)

	pr, pw := io.Pipe()
	done := make(chan error, 1)
	var meta *unpacked
	go func() {
		var err error
		meta, err = unpackTar(pr, stage, u)
		if err != nil {
			pr.CloseWithError(err) // the reader below stops feeding it
		} else {
			io.Copy(io.Discard, pr) // anything after the end marker
		}
		done <- err
	}()
	// Feed the tar in until the client ends its input.
	var readErr error
	for {
		rctx, cancel := context.WithTimeout(ctx, uploadIdle)
		kind, data, err := conn.Read(rctx)
		cancel()
		if err != nil {
			readErr = err
			break
		}
		if kind != websocket.MessageBinary {
			continue
		}
		if len(data) == 0 {
			break // the client's input has ended
		}
		if _, err := pw.Write(data); err != nil {
			// The tar was refused already; drain until the input ends.
			continue
		}
	}
	if readErr != nil {
		pw.CloseWithError(errors.New("aborted"))
		<-done
		s.opts.Logf("fs upload to %s: aborted: %v", u.dest, readErr)
		return
	}
	pw.Close()
	err = <-done
	if err == nil {
		err = placeRoots(stage, u, meta)
	}
	if err != nil {
		s.opts.Logf("fs upload to %s: %v", u.dest, err)
		var pe *policyError
		if errors.As(err, &pe) {
			conn.Close(statusPolicy, reasonPolicy)
		} else {
			conn.Close(websocket.StatusInternalError, reasonInternal)
		}
		return
	}
	conn.Close(websocket.StatusNormalClosure, "")
}

type dirMeta struct {
	rel  string // the tar's name
	perm os.FileMode
	mod  time.Time
}

// unpacked is what a tar held: its top-level names, and its directories'
// permissions and times, to apply once they are in place.
type unpacked struct {
	roots []string
	dirs  []dirMeta
}

// unpackTar writes the tar into stage, treating it as hostile.
func unpackTar(r io.Reader, stage string, u *fsUpload) (*unpacked, error) {
	tr := &tailReader{r: r}
	rd := tar.NewReader(tr)
	seen := map[string]bool{}
	dirs := map[string]bool{}  // directories the tar made
	links := map[string]bool{} // symbolic links the tar made
	meta := &unpacked{}
	var entries, size int64
	for {
		h, err := rd.Next()
		if err == io.EOF {
			if !tr.endMarker() {
				return nil, policyf("the tar has no end marker: it was cut short")
			}
			break
		}
		if err != nil {
			var pe *policyError
			if errors.As(err, &pe) || err.Error() == "aborted" {
				return nil, err
			}
			return nil, policyf("a malformed tar: %v", err)
		}
		name := strings.TrimSuffix(h.Name, "/")
		if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "\x00") {
			return nil, policyf("the tar names %q", h.Name)
		}
		parts := strings.Split(name, "/")
		for _, part := range parts {
			if part == "" || part == "." || part == ".." {
				return nil, policyf("the tar names %q", h.Name)
			}
		}
		if seen[name] {
			return nil, policyf("the tar names %q twice", name)
		}
		seen[name] = true
		// Nothing through a link the tar made, and a directory before what
		// it holds.
		for i := 1; i < len(parts); i++ {
			prefix := strings.Join(parts[:i], "/")
			if links[prefix] {
				return nil, policyf("%q would be written through the symbolic link %q", name, prefix)
			}
			if !dirs[prefix] {
				return nil, policyf("%q comes before its directory %q", name, prefix)
			}
		}
		if entries++; entries > u.entries {
			return nil, policyf("the tar holds more than the %d entries announced", u.entries)
		}
		if len(parts) == 1 {
			if int64(len(meta.roots)) >= u.roots {
				return nil, policyf("the tar holds more than the %d top-level entries announced", u.roots)
			}
			meta.roots = append(meta.roots, name)
		}
		target := filepath.Join(stage, filepath.FromSlash(name))
		perm := os.FileMode(h.Mode) & 0o777
		switch h.Typeflag {
		case tar.TypeDir:
			// Writable while it fills and moves; its own permissions and
			// time go on once it's in place (placeRoots).
			if err := os.Mkdir(target, 0o700); err != nil {
				return nil, err
			}
			dirs[name] = true
			meta.dirs = append(meta.dirs, dirMeta{rel: name, perm: perm, mod: h.ModTime})
		case tar.TypeReg, tar.TypeRegA:
			if size += h.Size; size > u.size {
				return nil, policyf("the tar holds more than the %d bytes announced", u.size)
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return nil, err
			}
			_, err = io.Copy(out, rd)
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				if errors.Is(err, io.ErrUnexpectedEOF) {
					return nil, policyf("the tar was cut short in %q", name)
				}
				return nil, err
			}
			if err := os.Chmod(target, perm); err != nil {
				return nil, err
			}
			os.Chtimes(target, h.ModTime, h.ModTime)
		case tar.TypeSymlink:
			if h.Linkname == "" {
				return nil, policyf("the symbolic link %q leads nowhere", name)
			}
			if err := os.Symlink(h.Linkname, target); err != nil {
				return nil, err
			}
			links[name] = true
		case tar.TypeLink:
			return nil, policyf("the tar holds a hard link, %q", name)
		case tar.TypeXGlobalHeader:
			continue
		default:
			return nil, policyf("the tar holds %q, which is not a file, directory or symbolic link", name)
		}
	}
	if len(meta.roots) == 0 {
		return nil, policyf("the tar holds nothing")
	}
	if !u.into && len(meta.roots) != 1 {
		return nil, policyf("the tar holds %d top-level entries for one name", len(meta.roots))
	}
	return meta, nil
}

// finalPath: where a staged top-level entry goes.
func (u *fsUpload) finalPath(root string) string {
	if u.into {
		return filepath.Join(u.dest, root)
	}
	return u.dest
}

// placeRoots moves the staged entries into place, by cp's rules: a file
// replaces a file, a directory that is there is merged into, and a file
// where a directory is (or the reverse) is refused, checked before anything
// moves.
func placeRoots(stage string, u *fsUpload, meta *unpacked) error {
	for _, root := range meta.roots {
		if err := checkPlace(filepath.Join(stage, root), u.finalPath(root)); err != nil {
			return err
		}
	}
	var moved []string // final paths that arrived whole, by rename
	for _, root := range meta.roots {
		if err := place(filepath.Join(stage, root), u.finalPath(root), &moved); err != nil {
			return err
		}
	}
	// The directories' own permissions and times, deepest first, for those
	// that arrived (not ones merged into).
	sort.Slice(meta.dirs, func(i, j int) bool {
		return strings.Count(meta.dirs[i].rel, "/") > strings.Count(meta.dirs[j].rel, "/")
	})
	for _, d := range meta.dirs {
		root, rest, _ := strings.Cut(d.rel, "/")
		final := u.finalPath(root)
		if rest != "" {
			final = filepath.Join(final, filepath.FromSlash(rest))
		}
		if !within(final, moved) {
			continue
		}
		os.Chtimes(final, d.mod, d.mod)
		os.Chmod(final, d.perm)
	}
	return nil
}

func within(p string, roots []string) bool {
	for _, r := range roots {
		if p == r || strings.HasPrefix(p, r+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func checkPlace(staged, final string) error {
	fi, err := os.Lstat(final)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	si, err := os.Lstat(staged)
	if err != nil {
		return err
	}
	switch {
	case si.IsDir() && fi.IsDir():
		names, err := readNames(staged)
		if err != nil {
			return err
		}
		for _, n := range names {
			if err := checkPlace(filepath.Join(staged, n), filepath.Join(final, n)); err != nil {
				return err
			}
		}
		return nil
	case si.IsDir():
		return policyf("%s is there and is not a directory", final)
	case fi.IsDir():
		return policyf("%s is a directory, so a file can't take its place", final)
	}
	return nil
}

func place(staged, final string, moved *[]string) error {
	si, err := os.Lstat(staged)
	if err != nil {
		return err
	}
	fi, err := os.Lstat(final)
	if err == nil && si.IsDir() && fi.IsDir() {
		names, err := readNames(staged)
		if err != nil {
			return err
		}
		for _, n := range names {
			if err := place(filepath.Join(staged, n), filepath.Join(final, n), moved); err != nil {
				return err
			}
		}
		return nil
	}
	if err := os.Rename(staged, final); err != nil {
		return err
	}
	*moved = append(*moved, final)
	return nil
}

func readNames(dir string) ([]string, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	sort.Strings(names)
	return names, err
}

// ---- download_begin ---------------------------------------------------------

type fsRoot struct {
	path, name string // what is sent, and its name in the tar
}

// fsEntry is one entry of a download's tar, as the call found it: the tar
// sends what was counted, and a file that shrank or went since fails it.
type fsEntry struct {
	path, name string
	mode       fs.FileMode
	size       int64
	mod        time.Time
	link       string
}

type fsDownload struct {
	block     *fsBlock
	roots     []fsRoot
	recursive bool
	entries   []fsEntry
}

func hasMeta(p string) bool { return strings.ContainsAny(p, "*?[") }

func (s *Server) fsDownloadBeginLocked(c *client, v *model.Session, b *model.Block, f *fsBlock, a object) (any, error) {
	if err := checkRef(str(a, "ref"), "download:"); err != nil {
		return nil, err
	}
	raw, _ := a["paths"].([]any)
	if len(raw) == 0 {
		return nil, bad("paths must name at least one file or directory")
	}
	d := &fsDownload{block: f, recursive: boolArg(a, "recursive", false)}
	byName := map[string]string{}
	for _, r := range raw {
		ps, ok := r.(string)
		if !ok || ps == "" {
			return nil, bad("paths must be non-empty strings")
		}
		p, err := f.resolve(ps)
		if err != nil {
			return nil, bad(err.Error())
		}
		var matches []string
		if hasMeta(p) {
			if _, err := filepath.Match(p, ""); err != nil {
				return nil, bad(p + ": syntax error in pattern")
			}
			matches, _ = filepath.Glob(p)
			if len(matches) == 0 {
				return nil, missing("not found: " + p + " matches nothing")
			}
		} else {
			if _, err := os.Stat(p); err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return nil, missing("not found: " + p + ": no such file or directory")
				}
				return nil, bad(err.Error())
			}
			matches = []string{p}
		}
		for _, m := range matches {
			m = filepath.Clean(m)
			fi, err := os.Stat(m) // a named link is followed
			if err != nil {
				return nil, bad(err.Error())
			}
			switch {
			case fi.IsDir() && !d.recursive:
				return nil, bad(m + ": is a directory; copying one needs recursion")
			case !fi.IsDir() && !fi.Mode().IsRegular():
				return nil, bad(m + ": is not a file or a directory, so it cannot be copied")
			}
			if syscall.Access(m, 4 /* R_OK */) != nil {
				return nil, bad(m + ": the server may not read it")
			}
			name := filepath.Base(m)
			if other, dup := byName[name]; dup {
				return nil, bad(fmt.Sprintf("%s: has the same name as %s, so one would replace the other", m, other))
			}
			byName[name] = m
			d.roots = append(d.roots, fsRoot{path: m, name: name})
		}
	}
	// Walk it all now, for the counts (and so a tree that can't be read is
	// refused before any bytes move).
	var size int64
	for _, r := range d.roots {
		err := walkSend(r.path, r.name, func(p, name string, fi os.FileInfo) error {
			e := fsEntry{path: p, name: name, mode: fi.Mode(), mod: fi.ModTime()}
			switch {
			case fi.Mode().IsRegular():
				e.size = fi.Size()
				size += e.size
			case fi.Mode()&fs.ModeSymlink != 0:
				target, err := os.Readlink(p)
				if err != nil {
					return err
				}
				e.link = target
			}
			d.entries = append(d.entries, e)
			return nil
		})
		if err != nil {
			return nil, bad(err.Error())
		}
	}
	s.sweepLocked()
	if len(s.tickets) >= maxTickets {
		return nil, &apiError{"resource_exhausted", "too many pending data connections"}
	}
	if err := f.reserve(); err != nil {
		return nil, err
	}
	tok := secret()
	s.tickets[tok] = &ticket{session: v.ID, block: b.ID, principal: c.principal, expires: time.Now().Add(ticketLife),
		kind: "fs-download", fsDown: d}
	return object{"ticket": tok, "expires_in_ms": ticketLife.Milliseconds(), "roots": len(d.roots),
		"entries": len(d.entries), "size": size}, nil
}

// walkSend calls fn for what a root sends, a directory before what it
// holds: the root (followed if a link), then, in a directory, its files,
// directories and links (not followed). Devices, FIFOs and sockets inside
// are skipped.
func walkSend(root, name string, fn func(path, name string, fi os.FileInfo) error) error {
	fi, err := os.Stat(root)
	if err != nil {
		return err
	}
	if err := fn(root, name, fi); err != nil {
		return err
	}
	if !fi.IsDir() {
		return nil
	}
	var walk func(dir, rel string) error
	walk = func(dir, rel string) error {
		names, err := readNames(dir)
		if err != nil {
			return err
		}
		for _, n := range names {
			p := filepath.Join(dir, n)
			fi, err := os.Lstat(p)
			if err != nil {
				return err
			}
			m := fi.Mode()
			if !m.IsRegular() && !m.IsDir() && m&fs.ModeSymlink == 0 {
				continue
			}
			r := path.Join(rel, n)
			if err := fn(p, r, fi); err != nil {
				return err
			}
			if m.IsDir() {
				if err := walk(p, r); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(root, name)
}

// msgWriter sends what is written to it in binary messages of up to
// chunkSize bytes.
type msgWriter struct {
	ctx  context.Context
	conn *websocket.Conn
	buf  []byte
}

func (w *msgWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		k := min(chunkSize-len(w.buf), len(p))
		w.buf = append(w.buf, p[:k]...)
		p = p[k:]
		if len(w.buf) == chunkSize {
			if err := w.Flush(); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}

func (w *msgWriter) Flush() error {
	if len(w.buf) == 0 {
		return nil
	}
	err := w.conn.Write(w.ctx, websocket.MessageBinary, w.buf)
	w.buf = w.buf[:0]
	return err
}

// sendFile copies a file's counted bytes into the tar: a file that can't
// be opened or read, or has fewer bytes than counted, fails the download.
func sendFile(w io.Writer, e fsEntry) error {
	f, err := os.Open(e.path)
	if err != nil {
		return &sendFailed{err}
	}
	defer f.Close()
	n, err := io.Copy(w, io.LimitReader(f, e.size))
	if err != nil {
		var rerr *os.PathError
		if errors.As(err, &rerr) {
			return &sendFailed{err}
		}
		return err // the stream: the client left
	}
	if n < e.size {
		return &sendFailed{fmt.Errorf("%s shrank while it was sent (%d of %d bytes)", e.path, n, e.size)}
	}
	return nil
}

// sendFailed: a file couldn't be read, or shrank or went after the call.
type sendFailed struct{ err error }

func (e *sendFailed) Error() string { return e.err.Error() }

func (s *Server) serveFSDownload(ctx context.Context, conn *websocket.Conn, d *fsDownload) {
	// Anything the client sends is dropped; reading notices it leaving.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		defer cancel()
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return
			}
		}
	}()
	w := &msgWriter{ctx: ctx, conn: conn}
	tw := tar.NewWriter(w)
	err := func() error {
		for _, e := range d.entries {
			h := &tar.Header{Name: e.name, Mode: int64(e.mode.Perm()), ModTime: e.mod, Format: tar.FormatPAX}
			switch {
			case e.mode.IsDir():
				h.Typeflag, h.Name = tar.TypeDir, e.name+"/"
			case e.mode&fs.ModeSymlink != 0:
				h.Typeflag, h.Linkname = tar.TypeSymlink, e.link
			default:
				h.Typeflag, h.Size = tar.TypeReg, e.size
			}
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
			if h.Typeflag != tar.TypeReg {
				continue
			}
			if err := sendFile(tw, e); err != nil {
				return err
			}
		}
		if err := tw.Close(); err != nil {
			return err
		}
		return w.Flush()
	}()
	if err != nil {
		var sf *sendFailed
		if errors.As(err, &sf) {
			s.opts.Logf("fs download: %v", err)
			conn.Close(websocket.StatusInternalError, reasonInternal)
		}
		return // otherwise the client left (aborted)
	}
	if conn.Write(ctx, websocket.MessageBinary, nil) != nil {
		return
	}
	conn.Close(websocket.StatusNormalClosure, "")
}
