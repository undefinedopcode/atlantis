package server

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

type tarEntry struct {
	name, body, link string
	dir, hard        bool
}

func makeTar(t *testing.T, es []tarEntry, end bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Mode: 0o640, ModTime: time.Unix(1600000000, 0), Format: tar.FormatPAX}
		switch {
		case e.dir:
			h.Typeflag, h.Mode = tar.TypeDir, 0o750
		case e.hard:
			h.Typeflag, h.Linkname = tar.TypeLink, e.link
		case e.link != "":
			h.Typeflag, h.Linkname = tar.TypeSymlink, e.link
		default:
			h.Typeflag, h.Size = tar.TypeReg, int64(len(e.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	if end {
		tw.Close()
	} else {
		tw.Flush()
	}
	return buf.Bytes()
}

var refN int

func newRef(kind string) string {
	refN++
	return fmt.Sprintf("%s:00000000-0000-4000-8000-%012d", kind, refN)
}

// The fs block (rev 23), as rex cp uses it: created detached, an upload of
// a tar put in place by cp's rules, a download of a tree, and the tar
// checked as hostile.
func TestFSBlock(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	dir := t.TempDir()
	sid := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": catShell}}})["session_id"].(string)
	r.must("session.attach", map[string]any{"session_id": sid})

	creators := r.must("block_creator.list", map[string]any{})["creators"].([]any)
	if creators[0].(map[string]any)["name"] != fsCreator {
		t.Fatalf("creators %v", creators)
	}
	block := r.must("session.new_block", map[string]any{"session_id": sid, "flavor": fsFlavor,
		"options": map[string]any{"working_dir": dir}, "label": "rex cp"})["block_id"].(string)
	method := func(name string, args map[string]any) (map[string]any, map[string]any) {
		return r.call("block.method", map[string]any{"session_id": sid, "block_id": block, "method": name, "args": args})
	}
	upload := func(args map[string]any, data []byte) websocket.StatusCode {
		t.Helper()
		args["ref"] = newRef("upload")
		up, e := method("upload_begin", args)
		if e != nil {
			t.Fatalf("upload_begin %v: %v", args, e)
		}
		c := openBytes(t, url, up["ticket"].(string))
		send(t, c, data)
		send(t, c, nil)
		code, msgs := closeCode(t, c)
		if len(msgs) != 1 || len(msgs[0]) != 0 {
			t.Fatalf("the block sent %d messages; want only the end of its output", len(msgs))
		}
		return code
	}

	// A tree into an existing directory, merged into what's there.
	os.MkdirAll(filepath.Join(dir, "dst", "tree"), 0o755)
	os.WriteFile(filepath.Join(dir, "dst", "tree", "old.txt"), []byte("old"), 0o644)
	tree := []tarEntry{{name: "tree", dir: true}, {name: "tree/sub", dir: true}, {name: "tree/sub/b.txt", body: "deep"},
		{name: "tree/link", link: "sub/b.txt"}}
	if code := upload(map[string]any{"path": "dst/", "roots": 1, "entries": 4, "size": 4}, makeTar(t, tree, true)); code != websocket.StatusNormalClosure {
		t.Fatalf("upload closed %d", code)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "dst", "tree", "sub", "b.txt")); string(b) != "deep" {
		t.Fatal("the file didn't arrive")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "dst", "tree", "old.txt")); string(b) != "old" {
		t.Fatal("the merge lost a file")
	}
	if l, _ := os.Readlink(filepath.Join(dir, "dst", "tree", "link")); l != "sub/b.txt" {
		t.Fatalf("link %q", l)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "dst", "tree", "sub")); fi.Mode().Perm() != 0o750 || fi.ModTime().Unix() != 1600000000 {
		t.Fatalf("directory %v %v", fi.Mode(), fi.ModTime())
	}
	// One entry onto a new name.
	if code := upload(map[string]any{"path": "dst/renamed.txt", "roots": 1, "entries": 1, "size": 2},
		makeTar(t, []tarEntry{{name: "x.txt", body: "hi"}}, true)); code != websocket.StatusNormalClosure {
		t.Fatalf("rename closed %d", code)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "dst", "renamed.txt")); string(b) != "hi" {
		t.Fatal("renamed file")
	}

	// Refused tars: the destination is unchanged and nothing is left over.
	os.WriteFile(filepath.Join(dir, "dst", "afile"), []byte("f"), 0o644)
	for _, c := range []struct {
		what    string
		entries int
		tar     []byte
	}{
		{"more entries than announced", 1, makeTar(t, []tarEntry{{name: "d", dir: true}, {name: "d/x", body: "1"}}, true)},
		{"no end marker", 1, makeTar(t, []tarEntry{{name: "p.txt", body: "1"}}, false)},
		{"a .. name", 1, makeTar(t, []tarEntry{{name: "../evil", body: "1"}}, true)},
		{"an absolute name", 1, makeTar(t, []tarEntry{{name: "/evil", body: "1"}}, true)},
		{"a hard link", 2, makeTar(t, []tarEntry{{name: "h", body: "1"}, {name: "h2", hard: true, link: "h"}}, true)},
		{"a name twice", 2, makeTar(t, []tarEntry{{name: "t", body: "1"}, {name: "t", body: "1"}}, true)},
		{"through a link", 3, makeTar(t, []tarEntry{{name: "l", dir: true}, {name: "l/s", link: "/tmp"}, {name: "l/s/x", body: "1"}}, true)},
		{"before its directory", 2, makeTar(t, []tarEntry{{name: "nd/x", body: "1"}, {name: "nd", dir: true}}, true)},
		{"a directory onto a file", 2, makeTar(t, []tarEntry{{name: "afile", dir: true}, {name: "afile/x", body: "1"}}, true)},
		{"garbage", 1, []byte("not a tar")},
	} {
		if code := upload(map[string]any{"path": "dst", "roots": 1, "entries": c.entries, "size": 2}, c.tar); code != statusPolicy {
			t.Errorf("%s: closed %d, want %d", c.what, code, statusPolicy)
		}
	}
	for _, n := range []string{"d", "p.txt", "evil", "h", "t", "l", "nd"} {
		if _, err := os.Lstat(filepath.Join(dir, "dst", n)); err == nil {
			t.Errorf("%s was left after a refused upload", n)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "evil")); err == nil {
		t.Error("a .. name escaped")
	}
	// The server removes its staging once the refusal is sent, so a moment.
	var staged []string
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if staged, _ = filepath.Glob(filepath.Join(dir, "dst", ".rex-upload-*")); len(staged) == 0 || time.Now().After(deadline) {
			break
		}
	}
	if len(staged) != 0 {
		t.Errorf("staging left behind: %v", staged)
	}

	// upload_begin's own refusals.
	for _, c := range []struct {
		args map[string]any
		code string
	}{
		{map[string]any{"ref": "x", "roots": 1, "entries": 1, "size": 1}, "bad_request"},
		{map[string]any{"ref": newRef("upload"), "roots": 0, "entries": 0, "size": 0}, "bad_request"},
		{map[string]any{"ref": newRef("upload"), "path": "dst/afile", "roots": 2, "entries": 2, "size": 1}, "bad_request"},
		{map[string]any{"ref": newRef("upload"), "path": "nope/x", "roots": 1, "entries": 1, "size": 1}, "not_found"},
		{map[string]any{"ref": newRef("upload"), "path": "dst", "roots": 1, "entries": 1, "size": 1 << 60}, "too_large"},
	} {
		if _, e := method("upload_begin", c.args); e == nil || e["code"] != c.code {
			t.Errorf("upload_begin %v: %v, want %s", c.args, e, c.code)
		}
	}

	// A download of the tree, and of a pattern.
	down := func(args map[string]any) ([]byte, websocket.StatusCode, map[string]any) {
		t.Helper()
		args["ref"] = newRef("download")
		d, e := method("download_begin", args)
		if e != nil {
			t.Fatalf("download_begin %v: %v", args, e)
		}
		c := openBytes(t, url, d["ticket"].(string))
		send(t, c, nil)
		code, msgs := closeCode(t, c)
		var all []byte
		for _, m := range msgs {
			all = append(all, m...)
		}
		if code == websocket.StatusNormalClosure && (len(msgs) == 0 || len(msgs[len(msgs)-1]) != 0) {
			t.Fatal("a download must end its output with an empty message")
		}
		return all, code, d
	}
	data, code, d := down(map[string]any{"paths": []any{"dst/tree"}, "recursive": true})
	if code != websocket.StatusNormalClosure || d["roots"] != float64(1) || d["entries"] != float64(5) || d["size"] != float64(7) {
		t.Fatalf("download %d %v", code, d)
	}
	var names []string
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		h, err := tr.Next()
		if err != nil {
			if err != io.EOF {
				t.Fatal(err)
			}
			break
		}
		names = append(names, h.Name)
	}
	if got := strings.Join(names, " "); got != "tree/ tree/link tree/old.txt tree/sub/ tree/sub/b.txt" {
		t.Fatalf("tar holds %s", got)
	}
	if _, code, d = down(map[string]any{"paths": []any{"dst/*.txt"}}); code != websocket.StatusNormalClosure || d["roots"] != float64(1) {
		t.Fatalf("pattern %d %v", code, d)
	}
	// A file that shrinks after the call fails the download.
	big := filepath.Join(dir, "big.bin")
	os.WriteFile(big, make([]byte, 1<<20), 0o644)
	ref := newRef("download")
	dd, e := method("download_begin", map[string]any{"ref": ref, "paths": []any{big}})
	if e != nil {
		t.Fatal(e)
	}
	os.Truncate(big, 10)
	c := openBytes(t, url, dd["ticket"].(string))
	if code, _ := closeCode(t, c); code != websocket.StatusInternalError {
		t.Fatalf("a shrunken file closed %d", code)
	}
	for _, c := range []struct {
		args map[string]any
		code string
	}{
		{map[string]any{"paths": []any{"dst/tree"}}, "bad_request"},                                // a directory without recursive
		{map[string]any{"paths": []any{"dst/zz*"}}, "not_found"},                                   // matches nothing
		{map[string]any{"paths": []any{"dst/[x"}}, "bad_request"},                                  // a bad pattern
		{map[string]any{"paths": []any{"dst/tree", "dst/tree"}, "recursive": true}, "bad_request"}, // two of one name
	} {
		c.args["ref"] = newRef("download")
		if _, e := method("download_begin", c.args); e == nil || e["code"] != c.code {
			t.Errorf("download_begin %v: %v, want %s", c.args, e, c.code)
		}
	}
	r.must("block.close", map[string]any{"session_id": sid, "block_id": block})
}

// --no-fs: no fs block.
func TestNoFS(t *testing.T) {
	_, url := startWith(t, Options{NoFS: true})
	r := connect(t, url, nil)
	sid := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": catShell}}})["session_id"].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	if _, e := r.call("session.new_block", map[string]any{"session_id": sid, "flavor": fsFlavor}); e == nil {
		t.Fatal("an fs block with --no-fs")
	}
	for _, c := range r.must("block_creator.list", map[string]any{})["creators"].([]any) {
		if c.(map[string]any)["name"] == fsCreator {
			t.Fatal("listed with --no-fs")
		}
	}
}
