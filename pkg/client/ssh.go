package client

// ssh:// endpoints, as Rex clients reach a host: run the system ssh (so the
// user's keys, agent and ~/.ssh/config apply) and, on the host,
//
//	sh -c 'PATH="$HOME/.local/bin:$PATH"; exec rex [-S unix://SOCKET] __internal dial-stdio'
//
// then speak the protocol over ssh's stdin and stdout, one ssh for each
// connection (the control connection, each data stream). A host with
// atlantis but no rex is reached through "atlantis dial-stdio".
//
// One login serves them all: the first runs ssh -f -N as a master
// (ControlMaster, ControlPersist), with as long as a person needs to answer
// it (a passphrase, Duo, Tailscale SSH's check: up to five minutes), its
// prompts and the host's text on the terminal or Options.SSHStderr; each
// connection then rides on it without logging in. Win32-OpenSSH has no
// ControlMaster, so there each connection logs in, under that same wait.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// SSHTarget is an ssh:// endpoint: ssh://[USER@]HOST[:PORT][/SOCKET].
type SSHTarget struct {
	User   string
	Host   string
	Port   string
	Socket string // the server's socket on the host; "": its default
}

func (t SSHTarget) String() string {
	u := url.URL{Scheme: "ssh", Host: t.Host, Path: t.Socket}
	if t.Port != "" {
		u.Host = net.JoinHostPort(t.Host, t.Port)
	}
	if t.User != "" {
		u.User = url.User(t.User)
	}
	return u.String()
}

// SSHLoginTimeout is how long a login may wait for its person: a
// passphrase, a Duo push, Tailscale SSH's check (as Rex waits).
const SSHLoginTimeout = 5 * time.Minute

// SSHPersist is how long a shared login lingers once its last connection
// has gone, for the next command.
const SSHPersist = 5 * time.Minute

// sshCommand is the ssh to run ($ATLANTIS_SSH: another, such as a wrapper).
func sshCommand() string {
	if s := os.Getenv("ATLANTIS_SSH"); s != "" {
		return s
	}
	return "ssh"
}

func parseSSH(s string) (Endpoint, error) {
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return Endpoint{}, fmt.Errorf("%q is not an ssh:// address (ssh://[USER@]HOST[:PORT][/SOCKET])", s)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return Endpoint{}, fmt.Errorf("%s: an ssh:// address has no query", s)
	}
	t := SSHTarget{Host: u.Hostname(), Port: u.Port()}
	if strings.HasPrefix(t.Host, "-") {
		return Endpoint{}, fmt.Errorf("%s: not a host name", s)
	}
	if u.User != nil {
		if _, ok := u.User.Password(); ok {
			return Endpoint{}, fmt.Errorf("%s: ssh asks for a password itself; leave it out", s)
		}
		t.User = u.User.Username()
		if strings.HasPrefix(t.User, "-") {
			return Endpoint{}, fmt.Errorf("%s: not a user name", s)
		}
	}
	if u.Path != "" && u.Path != "/" {
		t.Socket = u.Path
	}
	return Endpoint{SSH: t}, nil
}

// sshArgs: the options every ssh to t runs with, then its destination.
func (t SSHTarget) args(control string) []string {
	var a []string
	if t.Port != "" {
		a = append(a, "-p", t.Port)
	}
	if control != "" {
		a = append(a, "-o", "ControlPath="+control)
	}
	dest := t.Host
	if t.User != "" {
		dest = t.User + "@" + t.Host
	}
	return append(a, "--", dest)
}

// remoteCommand is what runs on the host, as one string (ssh hands it to
// the login shell there).
func (t SSHTarget) remoteCommand() string {
	sock := ""
	if t.Socket != "" {
		sock = " -S " + shellQuote("unix://"+t.Socket)
	}
	inner := `PATH="$HOME/.local/bin:$PATH"; ` +
		`if command -v rex >/dev/null 2>&1; then exec rex` + sock + ` __internal dial-stdio; fi; ` +
		`if command -v atlantis >/dev/null 2>&1; then exec atlantis dial-stdio` + sock + `; fi; ` +
		`echo "neither rex nor atlantis is installed here (looked in ~/.local/bin and PATH)" >&2; exit 127`
	return "sh -c " + shellQuote(inner)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// controlPath: where t's shared login listens, named by its destination;
// "" for none.
func controlPath(t SSHTarget) string {
	if runtime.GOOS == "windows" {
		return ""
	}
	var dirs []string
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		dirs = append(dirs, filepath.Join(d, "atlantis", "ssh"))
	}
	dirs = append(dirs, filepath.Join(os.TempDir(), fmt.Sprintf("atlantis-%d", os.Getuid()), "ssh"),
		filepath.Join("/tmp", fmt.Sprintf("atlantis-%d", os.Getuid()), "ssh"))
	for _, dir := range dirs {
		// A Unix socket's path is short (104 bytes on macOS), and ssh makes
		// the socket under a name 17 bytes longer first; ours is 40.
		if len(dir)+1+40+17 >= 104 {
			continue
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			continue
		}
		if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm()&0o077 != 0 {
			continue // open to others: not for a login
		}
		sum := sha256.Sum256([]byte(t.User + "\x00" + t.Host + "\x00" + t.Port))
		return filepath.Join(dir, hex.EncodeToString(sum[:20]))
	}
	return ""
}

// sshLogins: one login at a time per destination, so two connections
// opening together don't each ask for a passphrase.
var sshLogins sync.Map // SSHTarget → *sync.Mutex

// sshLogin makes sure a shared login to t is up (with ControlMaster), and
// says where it listens; "" when connections log in each on their own.
func sshLogin(ctx context.Context, t SSHTarget, stderr io.Writer, env []string) (string, error) {
	control := controlPath(t)
	if control == "" {
		return "", nil
	}
	m, _ := sshLogins.LoadOrStore(t, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()
	check := exec.CommandContext(ctx, sshCommand(), append([]string{"-O", "check"}, t.args(control)...)...)
	if check.Run() == nil {
		return control, nil
	}
	os.Remove(control) // one left by a login that died: ssh won't replace it
	lctx, cancel := context.WithTimeout(ctx, SSHLoginTimeout)
	defer cancel()
	args := append([]string{"-f", "-N", "-T", "-o", "ControlMaster=yes",
		"-o", "ControlPersist=" + fmt.Sprint(int(SSHPersist/time.Second))}, t.args(control)...)
	login := exec.CommandContext(lctx, sshCommand(), args...)
	login.Env = sshEnv(env)
	// The master stays in the background holding stderr, so a pipe would
	// never end: its messages go to a file of ours, passed on as they come
	// (its prompts, the host's text: a Duo push, Tailscale's check URL).
	f, err := os.CreateTemp("", "atlantis-ssh-*.log")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	login.Stderr = f
	// Read through a handle of its own: ssh's writes move f's offset.
	r, err := os.Open(f.Name())
	if err != nil {
		return "", err
	}
	defer r.Close()
	var msgs bytes.Buffer
	follow := func() {
		var buf [4096]byte
		for msgs.Len() < 64<<10 {
			n, _ := r.Read(buf[:])
			if n == 0 {
				return
			}
			msgs.Write(buf[:n])
			if stderr != nil {
				stderr.Write(buf[:n])
			}
		}
	}
	if err := login.Start(); err != nil {
		return "", fmt.Errorf("running %s: %w", sshCommand(), err)
	}
	exited := make(chan error, 1)
	go func() { exited <- login.Wait() }()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for err == nil {
		select {
		case err = <-exited:
			follow()
			if err == nil {
				return control, nil
			}
		case <-tick.C:
			follow()
		}
	}
	if lctx.Err() == context.DeadlineExceeded {
		return "", fmt.Errorf("ssh %s: the login didn't finish in %v", t.Host, SSHLoginTimeout)
	}
	if msg := strings.TrimSpace(msgs.String()); msg != "" {
		return "", fmt.Errorf("ssh %s: %s", t.Host, lastLine(msg))
	}
	return "", fmt.Errorf("ssh %s: %w", t.Host, err)
}

// sshEnv: this process's environment and extra (nil: just this one's).
func sshEnv(extra []string) []string {
	if len(extra) == 0 {
		return nil
	}
	return append(os.Environ(), extra...)
}

// lastLine: what ssh said last, without its own "ssh: ".
func lastLine(s string) string {
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[i+1:])
	}
	return strings.TrimPrefix(s, "ssh: ")
}

// dialSSH runs ssh to t's server and gives its stdin and stdout as a
// connection. control is the shared login's ("": this ssh logs in).
func dialSSH(t SSHTarget, control string, stderr io.Writer, env []string) (net.Conn, error) {
	args := []string{"-T", "-e", "none"}
	if control != "" {
		// Only ever through the shared login: never a second prompt.
		args = append(args, "-o", "ControlMaster=no", "-o", "BatchMode=yes")
	}
	args = append(append(args, t.args(control)...), t.remoteCommand())
	cmd := exec.Command(sshCommand(), args...)
	cmd.Env = sshEnv(env)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	c := &sshConn{cmd: cmd, r: stdout, w: stdin, host: t.Host, exited: make(chan struct{})}
	if control != "" || stderr == nil {
		cmd.Stderr = &c.errs
	} else {
		cmd.Stderr = io.MultiWriter(stderr, &c.errs) // its login's prompts
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("running %s: %w", sshCommand(), err)
	}
	go func() {
		cmd.Wait()
		close(c.exited)
	}()
	return c, nil
}

// SSHError is what ssh, or the far end, said when it ended.
type SSHError struct{ Host, Msg string }

func (e *SSHError) Error() string { return "ssh " + e.Host + ": " + e.Msg }

// sshConn is an ssh process's stdin and stdout.
type sshConn struct {
	cmd    *exec.Cmd
	r      io.ReadCloser
	w      io.WriteCloser
	host   string
	errs   lockedBuffer
	exited chan struct{}
	once   sync.Once
}

func (c *sshConn) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if err == io.EOF && n == 0 {
		// ssh ended: say why, if it said.
		select {
		case <-c.exited:
		case <-time.After(2 * time.Second):
		}
		if msg := strings.TrimSpace(c.errs.String()); msg != "" {
			return 0, &SSHError{Host: c.host, Msg: lastLine(msg)}
		}
	}
	return n, err
}

func (c *sshConn) Write(p []byte) (int, error) { return c.w.Write(p) }

func (c *sshConn) Close() error {
	c.once.Do(func() {
		c.w.Close() // the far end sees EOF and closes in turn
		go func() {
			select {
			case <-c.exited:
			case <-time.After(3 * time.Second):
				c.cmd.Process.Kill()
			}
		}()
	})
	return nil
}

type sshAddr string

func (a sshAddr) Network() string { return "ssh" }
func (a sshAddr) String() string  { return string(a) }

func (c *sshConn) LocalAddr() net.Addr                { return sshAddr("localhost") }
func (c *sshConn) RemoteAddr() net.Addr               { return sshAddr(c.host) }
func (c *sshConn) SetDeadline(t time.Time) error      { return nil }
func (c *sshConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *sshConn) SetWriteDeadline(t time.Time) error { return nil }

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() > 64<<10 {
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
