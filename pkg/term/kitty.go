package term

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	ghostty "go.mitchellh.com/libghostty"
)

// Kitty graphics, as Rex's server has them: images a program sends as a
// file, a temporary file or shared memory are read here and sent on inline
// (t=d), so the Ghostty terminal, its snapshots and every client (remote
// ones too, which can't read the server's files) see the same image. PNGs
// are decoded here too: without a decoder, libghostty keeps none, and a
// stream opened later (a reattach) starts from a snapshot without them.

const (
	// kittyMaxFile is the most bytes read for one image.
	kittyMaxFile = 32 << 20
	// kittyMaxHead is the most of a command's keys (and, for one read
	// here, its path) held while deciding.
	kittyMaxHead = 4096
	// kittyChunk is the base64 bytes in each chunk sent on, as kitty's
	// own clients send them.
	kittyChunk = 4096
	// kittyMaxPixels bounds a PNG's decoded size.
	kittyMaxPixels = 64 << 20
	// kittyStorage is the most image data a screen keeps, as Rex's server
	// keeps (128 MiB, measured against Rex 1.0.2), where libghostty's own
	// default is 10 MB: past it, the oldest images go, and a bigger one is
	// refused.
	kittyStorage = 128 << 20
)

func init() {
	ghostty.SysSetDecodePng(decodePng)
}

func decodePng(data []byte) (*ghostty.SysImage, error) {
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || int64(cfg.Width)*int64(cfg.Height) > kittyMaxPixels/4 {
		return nil, fmt.Errorf("png %dx%d too large", cfg.Width, cfg.Height)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	b := img.Bounds()
	n, ok := img.(*image.NRGBA)
	if !ok || n.Stride != 4*b.Dx() {
		n = image.NewNRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
		draw.Draw(n, n.Bounds(), img, b.Min, draw.Src)
	}
	return &ghostty.SysImage{Width: uint32(b.Dx()), Height: uint32(b.Dy()), Data: n.Pix}, nil
}

// kittyScanner rewrites a program's output, across reads, so Kitty
// graphics commands that name a file or shared memory carry the image
// instead. Everything else passes through unchanged; a command is held
// only until its keys are in, and only one to be read here is held whole.
type kittyScanner struct {
	state int    // one of the ks* states
	esc   bool   // an ESC inside a command, perhaps the start of ST
	held  []byte // bytes not yet passed on: ESC, ESC _, or a command's start
	read  readFn // reads a medium; nil: kittyRead
}

type readFn func(medium string, payload []byte, keys []kittyKey) ([]byte, error)

const (
	ksText   = iota
	ksEsc    // ESC
	ksAPC    // ESC _
	ksKeys   // ESC _ G, the keys so far
	ksPass   // a command passed on as it comes
	ksMedium // a command to read here, held whole
)

// scan gives the bytes to pass on for data, and the replies for the
// program: errors for images that couldn't be read.
func (sc *kittyScanner) scan(data []byte) (out, reply []byte) {
	if sc.state == ksText && bytes.IndexByte(data, 0x1b) < 0 {
		return data, nil
	}
	out = make([]byte, 0, len(data)+len(sc.held))
	for i := 0; i < len(data); i++ {
		c := data[i]
		switch sc.state {
		case ksText:
			if c == 0x1b {
				sc.state, sc.held = ksEsc, append(sc.held[:0], c)
			} else {
				out = append(out, c)
			}
		case ksEsc:
			switch c {
			case '_':
				sc.state, sc.held = ksAPC, append(sc.held, c)
			case 0x1b:
				out = append(out, sc.held...)
				sc.held = sc.held[:0]
				sc.held = append(sc.held, c)
			default:
				out = append(append(out, sc.held...), c)
				sc.state, sc.held = ksText, sc.held[:0]
			}
		case ksAPC:
			if c == 'G' {
				sc.state, sc.held, sc.esc = ksKeys, append(sc.held, c), false
			} else {
				out = append(out, sc.held...)
				sc.state, sc.held = ksText, sc.held[:0]
				i-- // ESC here starts again; anything else is text
			}
		case ksKeys, ksPass, ksMedium:
			if sc.esc {
				sc.esc = false
				if c == '\\' {
					cmd := append(sc.held, c)
					sc.held = sc.held[:0]
					st := sc.state
					sc.state = ksText
					switch st {
					case ksPass:
						out = append(out, 0x1b, '\\')
					default:
						o, r := sc.finish(cmd)
						out, reply = append(out, o...), append(reply, r...)
					}
					continue
				}
				// ESC without '\' ends the string (as the parser has it):
				// what was held goes on as it was, and the ESC starts over.
				if sc.state != ksPass {
					out = append(out, sc.held[:len(sc.held)-1]...)
				}
				sc.state, sc.held = ksEsc, append(sc.held[:0], 0x1b)
				i--
				continue
			}
			if sc.state == ksPass {
				if c == 0x1b {
					sc.esc = true
				} else {
					out = append(out, c)
				}
				continue
			}
			sc.held = append(sc.held, c)
			if c == 0x1b {
				sc.esc = true
				continue
			}
			if sc.state == ksKeys && c == ';' {
				if !kittyReadHere(parseKittyKeys(sc.held[3 : len(sc.held)-1])) {
					out = append(out, sc.held...)
					sc.state, sc.held = ksPass, sc.held[:0]
					continue
				}
				sc.state = ksMedium
			}
			if len(sc.held) > kittyMaxHead {
				out = append(out, sc.held...)
				sc.state, sc.held = ksPass, sc.held[:0]
			}
		}
	}
	return out, reply
}

// finish gives what a whole command (ESC _ G … ESC \) becomes.
func (sc *kittyScanner) finish(cmd []byte) (out, reply []byte) {
	body := cmd[3 : len(cmd)-2]
	head, payload, ok := bytes.Cut(body, []byte{';'})
	keys := parseKittyKeys(head)
	if !ok || !kittyReadHere(keys) {
		return cmd, nil
	}
	medium := kittyGet(keys, 't')
	read := sc.read
	if read == nil {
		read = kittyRead
	}
	data, err := read(medium, payload, keys)
	if err != nil {
		return nil, kittyReply(keys, err.Error())
	}
	return kittyInline(keys, data), nil
}

type kittyKey struct {
	k byte
	v string
}

func parseKittyKeys(head []byte) []kittyKey {
	var keys []kittyKey
	for _, kv := range bytes.Split(head, []byte{','}) {
		k, v, ok := bytes.Cut(kv, []byte{'='})
		if !ok || len(k) != 1 {
			continue
		}
		keys = append(keys, kittyKey{k[0], string(v)})
	}
	return keys
}

func kittyGet(keys []kittyKey, k byte) string {
	for _, kv := range keys {
		if kv.k == k {
			return kv.v
		}
	}
	return ""
}

// kittyReadHere: the command names a medium read on this side.
func kittyReadHere(keys []kittyKey) bool {
	switch kittyGet(keys, 't') {
	case "f", "t", "s":
		return true
	}
	return false
}

// kittyInline is a transmission of data in chunks, with the command's
// keys but for the medium (t, O, S, m); raw pixels not already compressed
// are compressed.
func kittyInline(keys []kittyKey, data []byte) []byte {
	var head []byte
	f, o, q := kittyGet(keys, 'f'), kittyGet(keys, 'o'), kittyGet(keys, 'q')
	for _, kv := range keys {
		switch kv.k {
		case 't', 'O', 'S', 'm':
			continue
		}
		if len(head) > 0 {
			head = append(head, ',')
		}
		head = append(head, kv.k, '=')
		head = append(head, kv.v...)
	}
	if o == "" && f != "100" && len(data) > 1024 {
		var z bytes.Buffer
		w, _ := zlib.NewWriterLevel(&z, zlib.BestSpeed)
		w.Write(data)
		w.Close()
		data = z.Bytes()
		if len(head) > 0 {
			head = append(head, ',')
		}
		head = append(head, "o=z"...)
	}
	enc := base64.StdEncoding.EncodeToString(data)
	var out []byte
	for first := true; first || len(enc) > 0; first = false {
		n := min(len(enc), kittyChunk)
		more := "0"
		if n < len(enc) {
			more = "1"
		}
		out = append(out, "\x1b_G"...)
		if first {
			out = append(out, head...)
			if len(head) > 0 {
				out = append(out, ',')
			}
		} else if q != "" {
			out = append(out, "q="+q+","...)
		}
		out = append(out, "m="+more+";"...)
		out = append(out, enc[:n]...)
		out = append(out, "\x1b\\"...)
		enc = enc[n:]
	}
	return out
}

// kittyReply is an error for the program, as kitty answers: to a command
// with an image id or number, unless q=2 asks for none.
func kittyReply(keys []kittyKey, msg string) []byte {
	if kittyGet(keys, 'q') == "2" {
		return nil
	}
	var ids []string
	for _, k := range []byte{'i', 'I', 'p'} {
		if v := kittyGet(keys, k); v != "" {
			ids = append(ids, string(k)+"="+v)
		}
	}
	if len(ids) == 0 || (ids[0][0] == 'p') {
		return nil
	}
	return []byte("\x1b_G" + strings.Join(ids, ",") + ";" + msg + "\x1b\\")
}

type kittyErr string

func (e kittyErr) Error() string { return string(e) }

const (
	errKittyBadFile = kittyErr("EBADF:Failed to read image data")
	errKittyMedium  = kittyErr("EINVAL:Unsupported medium")
	errKittyTooBig  = kittyErr("EFBIG:Image too large")
	errKittyTemp    = kittyErr("EPERM:Not a temporary file")
)

// kittyRead reads what a command names: a file (f), a temporary file,
// deleted once read (t), or shared memory, unlinked once read (s); O= and
// S= give where and how much. Every failure to open or read is the same
// error, so a program can't use it to learn about files.
func kittyRead(medium string, payload []byte, keys []kittyKey) ([]byte, error) {
	name, err := base64.StdEncoding.DecodeString(string(payload))
	if err != nil || len(name) == 0 || bytes.IndexByte(name, 0) >= 0 {
		return nil, errKittyBadFile
	}
	var off, size int64
	fmt.Sscan(kittyGet(keys, 'O'), &off)
	fmt.Sscan(kittyGet(keys, 'S'), &size)
	if off < 0 || size < 0 {
		return nil, errKittyBadFile
	}
	if size > kittyMaxFile {
		return nil, errKittyTooBig
	}
	path := string(name)
	switch medium {
	case "s":
		if runtime.GOOS != "linux" || strings.Contains(strings.TrimPrefix(path, "/"), "/") {
			return nil, errKittyMedium
		}
		path = "/dev/shm/" + strings.TrimPrefix(path, "/")
	case "f", "t":
		if !filepath.IsAbs(path) {
			return nil, errKittyBadFile
		}
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			return nil, errKittyBadFile
		}
		for _, p := range []string{"/proc/", "/sys/", "/dev/"} {
			if strings.HasPrefix(real+"/", p) && !strings.HasPrefix(real, "/dev/shm/") {
				return nil, errKittyBadFile
			}
		}
		if medium == "t" && !kittyTempFile(real) {
			return nil, errKittyTemp
		}
	}
	data, err := readKittyFile(path, off, size)
	if medium == "t" || medium == "s" {
		os.Remove(path)
	}
	return data, err
}

func readKittyFile(path string, off, size int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errKittyBadFile
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errKittyBadFile
	}
	if size == 0 {
		size = st.Size() - off
	}
	if size > kittyMaxFile {
		return nil, errKittyTooBig
	}
	if size <= 0 {
		return nil, errKittyBadFile
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(io.NewSectionReader(f, off, size), data); err != nil {
		return nil, errKittyBadFile
	}
	return data, nil
}

// kittyTempFile: a file kitty would delete, in a temporary directory and
// with tty-graphics-protocol in its name.
func kittyTempFile(path string) bool {
	if !strings.Contains(filepath.Base(path), "tty-graphics-protocol") {
		return false
	}
	dir := filepath.Dir(path)
	for _, t := range []string{os.TempDir(), "/tmp", "/var/tmp", "/dev/shm"} {
		if r, err := filepath.EvalSymlinks(t); err == nil && r == dir {
			return true
		}
	}
	return false
}
