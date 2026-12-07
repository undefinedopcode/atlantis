package term

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ghostty "go.mitchellh.com/libghostty"
)

// scanSplit feeds data to a fresh scanner cut at at, and gives all it
// passed on and replied.
func scanSplit(sc *kittyScanner, data []byte, at int) (out, reply []byte) {
	o1, r1 := sc.scan(data[:at])
	out = append(out, o1...)
	reply = append(reply, r1...)
	o2, r2 := sc.scan(data[at:])
	return append(out, o2...), append(reply, r2...)
}

func TestKittyScannerPassesThrough(t *testing.T) {
	inputs := []string{
		"plain text\r\n",
		"\x1b[31mred\x1b[0m \x1b]0;title\x07 \x1b]7577;x\x1b\\",
		"\x1b_Ga=T,f=32,s=1,v=1;AAAA/w==\x1b\\after",
		"\x1b_Ga=T,f=100,m=1;AAAA\x1b\\\x1b_Gm=0;BBBB\x1b\\",
		"\x1b_Ga=p,i=3\x1b\\",  // no payload
		"\x1b_Ga=d\x1b[31mx",   // ESC ends a command without ST
		"\x1b\x1b_Gq=2;\x1b\\", // ESC ESC
		"\x1b_rex1;1;{}\x1b\\", // not Kitty's
		"\x1b_Ga=T,t=d;" + strings.Repeat("A", 3*kittyMaxHead) + "\x1b\\",
		"tail\x1b",
	}
	for _, in := range inputs {
		for at := 0; at <= len(in); at++ {
			var sc kittyScanner
			out, reply := scanSplit(&sc, []byte(in), at)
			want := in
			if strings.HasSuffix(in, "\x1b") {
				want = in[:len(in)-1] // a trailing ESC waits for what follows
			}
			if string(out) != want || reply != nil {
				t.Fatalf("%q cut at %d: got %q, reply %q", in, at, out, reply)
			}
		}
	}
}

func TestKittyScannerReadsFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "img.png")
	os.WriteFile(path, []byte("0123456789PNGDATA"), 0o644)
	in := "a\x1b_Ga=T,f=100,t=f,i=7,O=10,S=7,q=1;" + b64(path) + "\x1b\\b"
	want := "a\x1b_Ga=T,f=100,i=7,q=1,m=0;" + b64("PNGDATA") + "\x1b\\b"
	for at := 0; at <= len(in); at++ {
		var sc kittyScanner
		out, reply := scanSplit(&sc, []byte(in), at)
		if string(out) != want || reply != nil {
			t.Fatalf("cut at %d: got %q, reply %q", at, out, reply)
		}
	}
}

func TestKittyScannerCompressesAndChunks(t *testing.T) {
	raw := bytes.Repeat([]byte{1, 2, 3, 4}, 64<<10)
	var sc kittyScanner
	sc.read = func(medium string, _ []byte, _ []kittyKey) ([]byte, error) {
		if medium != "s" {
			t.Fatalf("medium %q", medium)
		}
		return raw, nil
	}
	out, _ := sc.scan([]byte("\x1b_Ga=T,f=32,s=256,v=256,t=s,S=262144,i=1;" + b64("/x") + "\x1b\\"))
	cmds := strings.Split(strings.TrimSuffix(string(out), "\x1b\\"), "\x1b\\")
	if !strings.HasPrefix(cmds[0], "\x1b_Ga=T,f=32,s=256,v=256,i=1,o=z,m=") {
		t.Fatalf("first chunk %.60q", cmds[0])
	}
	var enc strings.Builder
	for i, c := range cmds {
		head, payload, _ := strings.Cut(strings.TrimPrefix(c, "\x1b_G"), ";")
		last := i == len(cmds)-1
		if strings.HasSuffix(head, "m=1") == last || len(payload) > kittyChunk {
			t.Fatalf("chunk %d of %d: %q, %d bytes", i, len(cmds), head, len(payload))
		}
		enc.WriteString(payload)
	}
	z, _ := base64.StdEncoding.DecodeString(enc.String())
	zr, err := zlib.NewReader(bytes.NewReader(z))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(zr)
	if !bytes.Equal(got, raw) {
		t.Fatalf("%d bytes back, want %d", len(got), len(raw))
	}
}

func TestKittyScannerErrors(t *testing.T) {
	missing := b64("/nonexistent/img.png")
	cases := []struct{ in, reply string }{
		{"\x1b_Ga=T,t=f,i=5;" + missing + "\x1b\\", "\x1b_Gi=5;EBADF:Failed to read image data\x1b\\"},
		{"\x1b_Ga=T,t=f,i=5,I=9,p=2;" + missing + "\x1b\\", "\x1b_Gi=5,I=9,p=2;EBADF:Failed to read image data\x1b\\"},
		{"\x1b_Ga=T,t=f,i=5,q=2;" + missing + "\x1b\\", ""},
		{"\x1b_Ga=T,t=f;" + missing + "\x1b\\", ""},
		{"\x1b_Ga=T,t=f,i=5;" + b64("relative.png") + "\x1b\\", "\x1b_Gi=5;EBADF:Failed to read image data\x1b\\"},
		{"\x1b_Ga=T,t=f,i=5;" + b64("/proc/self/environ") + "\x1b\\", "\x1b_Gi=5;EBADF:Failed to read image data\x1b\\"},
		{"\x1b_Ga=T,t=f,i=5;" + b64("/dev/zero") + "\x1b\\", "\x1b_Gi=5;EBADF:Failed to read image data\x1b\\"},
	}
	for _, c := range cases {
		var sc kittyScanner
		out, reply := sc.scan([]byte(c.in))
		if len(out) != 0 || string(reply) != c.reply {
			t.Errorf("%q: out %q, reply %q", c.in, out, reply)
		}
	}
}

func TestKittyTempFiles(t *testing.T) {
	tmp := os.TempDir()
	keep, err := os.CreateTemp(tmp, "plain-*.rgba")
	if err != nil {
		t.Fatal(err)
	}
	keep.WriteString("data")
	keep.Close()
	defer os.Remove(keep.Name())
	gone, _ := os.CreateTemp(tmp, "x-tty-graphics-protocol-*.rgba")
	gone.WriteString("data")
	gone.Close()
	defer os.Remove(gone.Name())

	var sc kittyScanner
	_, reply := sc.scan([]byte("\x1b_Gt=t,i=1;" + b64(keep.Name()) + "\x1b\\"))
	if !strings.Contains(string(reply), "EPERM") {
		t.Fatalf("a temporary file without the name: %q", reply)
	}
	if _, err := os.Stat(keep.Name()); err != nil {
		t.Fatal("a file kitty wouldn't delete was deleted")
	}
	out, reply := sc.scan([]byte("\x1b_Gt=t,i=1;" + b64(gone.Name()) + "\x1b\\"))
	if reply != nil || !strings.Contains(string(out), b64("data")) {
		t.Fatalf("out %q, reply %q", out, reply)
	}
	if _, err := os.Stat(gone.Name()); err == nil {
		t.Fatal("the temporary file is still there")
	}
}

// The snapshot a reattaching client starts from has the images, however
// the program sent them: PNG or raw pixels, inline or as a file.
func TestKittyImagesInSnapshot(t *testing.T) {
	img := image.NewNRGBA(image.Rect(0, 0, 4, 4))
	for i := range img.Pix {
		img.Pix[i] = 0xff
	}
	img.Set(1, 1, color.NRGBA{255, 0, 0, 255})
	var pngb bytes.Buffer
	png.Encode(&pngb, img)
	dir := t.TempDir()
	pngPath := filepath.Join(dir, "m.png")
	rawPath := filepath.Join(dir, "m.rgba")
	os.WriteFile(pngPath, pngb.Bytes(), 0o644)
	os.WriteFile(rawPath, img.Pix, 0o644)
	enc := base64.StdEncoding.EncodeToString
	script := filepath.Join(dir, "out")
	os.WriteFile(script, []byte(
		"\x1b_Ga=T,f=32,s=4,v=4,i=1,q=2;"+enc(img.Pix)+"\x1b\\"+
			"\x1b_Ga=T,f=100,i=2,q=2;"+enc(pngb.Bytes())+"\x1b\\"+
			"\x1b_Ga=T,f=100,t=f,i=3,q=2;"+enc([]byte(pngPath))+"\x1b\\"+
			"\x1b_Ga=T,f=32,s=4,v=4,t=f,i=4,q=2;"+enc([]byte(rawPath))+"\x1b\\"+
			"done\r\n"), 0o644)

	tm := run(t, "sh", "-c", "cat "+script+"; sleep 5")
	tm.Run()
	s, err := tm.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	collect(t, s, "done")
	time.Sleep(50 * time.Millisecond)

	tm.mu.Lock()
	snap, err := tm.vt.Snapshot()
	tm.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	d, err := ghostty.NewSnapshotDecoderBytes(snap)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	restored, err := d.Ready()
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	for {
		more, err := d.Next()
		if err != nil {
			t.Fatal(err)
		}
		if !more {
			break
		}
	}
	kg, err := restored.KittyGraphics()
	if err != nil {
		t.Fatal(err)
	}
	for id := uint32(1); id <= 4; id++ {
		im := kg.Image(id)
		if im == nil {
			t.Errorf("image %d isn't in the snapshot", id)
			continue
		}
		px, err := im.Pixels()
		if err != nil || len(px) < 4*4*4 || px[(1*4+1)*4] != 255 || px[(1*4+1)*4+1] != 0 {
			t.Errorf("image %d: pixels %v, %v", id, px, err)
		}
	}
}

// A screen keeps images past libghostty's 10 MB, as Rex's server does,
// the alternate screen too.
func TestKittyStorageLimit(t *testing.T) {
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	zw.Write(make([]byte, 2000*2500*4)) // 20 MB of pixels
	zw.Close()
	data := base64.StdEncoding.EncodeToString(z.Bytes())
	send := func(id int) string {
		var b strings.Builder
		for i := 0; i < len(data); i += 4096 {
			more := 0
			if i+4096 < len(data) {
				more = 1
			}
			if i == 0 {
				fmt.Fprintf(&b, "\x1b_Ga=t,f=32,o=z,s=2000,v=2500,i=%d,m=%d;", id, more)
			} else {
				fmt.Fprintf(&b, "\x1b_Gm=%d;", more)
			}
			b.WriteString(data[i:min(i+4096, len(data))])
			b.WriteString("\x1b\\")
		}
		return b.String()
	}
	file := filepath.Join(t.TempDir(), "out")
	os.WriteFile(file, []byte(send(4)+"\x1b[?1049h"+send(5)), 0o644)
	tm := run(t, "sh", "-c", "stty raw -echo; cat "+file+"; cat -v")
	tm.Run()
	s, _ := tm.OpenStream()
	got := string(collect(t, s, "i=5;OK"))
	if !strings.Contains(got, "i=4;OK") {
		t.Fatalf("the primary screen's image: %q", got[max(0, len(got)-200):])
	}
}
