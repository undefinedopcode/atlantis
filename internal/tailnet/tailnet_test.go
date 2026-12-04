package tailnet

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"

	"github.com/undefinedopcode/atlantis/internal/identity"
)

func who(user tailcfg.UserID, tags ...string) *apitype.WhoIsResponse {
	return &apitype.WhoIsResponse{Node: &tailcfg.Node{User: user, Name: "laptop.tail1234.ts.net.", Tags: tags, StableID: "n1"},
		UserProfile: &tailcfg.UserProfile{ID: user, LoginName: "me@example.com"}}
}

func TestIdentify(t *testing.T) {
	for _, tc := range []struct {
		name  string
		owner tailcfg.UserID
		who   *apitype.WhoIsResponse
		allow bool
		ok    bool
	}{
		{"owner", 42, who(42), false, true},
		{"another account", 42, who(7), false, false},
		{"owner not known yet", 0, who(42), false, false},
		{"a tagged node of the owner's", 42, who(42, "tag:ci"), false, false},
		{"members allowed", 42, who(7), true, true},
		{"tagged, members allowed", 42, who(42, "tag:ci"), true, true},
		{"unidentified", 42, nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Identify(tc.who, tc.owner, tc.allow)
			if (err == nil) != tc.ok {
				t.Fatalf("admitted %v, err %v", err == nil, err)
			}
			if err != nil {
				return
			}
			if p.Kind != "tailscale" || p.Node != "laptop" || p.Local() {
				t.Fatalf("principal %+v", p)
			}
			if len(tc.who.Node.Tags) > 0 && (p.Login != "" || p.User != "node:n1") {
				t.Fatalf("a tagged node is its own principal: %+v", p)
			}
			if len(tc.who.Node.Tags) == 0 && p.Login != "me@example.com" {
				t.Fatalf("login %+v", p)
			}
		})
	}
	// The same person on two devices is one principal.
	a, _ := Identify(who(42), 42, false)
	other := who(42)
	other.Node.Name = "phone.tail1234.ts.net."
	b, _ := Identify(other, 42, false)
	if a.Key() != b.Key() {
		t.Fatal("one account, one principal")
	}
}

// fake is a tsnet node: listeners are in-memory pipes, WhoIs is scripted.
type fake struct {
	mu      sync.Mutex
	status  *ipnstate.Status
	who     *apitype.WhoIsResponse
	ls      []*pipeListener
	closed  bool
	renamed string
	out     bool
	certs   int
	tls     bool
	dialed  []string
}

type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(100, 64, 0, 1), Port: 80} }

func (f *fake) Start() error { return nil }
func (f *fake) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	for _, l := range f.ls {
		l.Close()
	}
	return nil
}
func (f *fake) Dial(_ context.Context, network, addr string) (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dialed = append(f.dialed, network+" "+addr)
	c, _ := net.Pipe()
	return c, nil
}
func (f *fake) Listen(string, string) (net.Listener, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	l := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	f.ls = append(f.ls, l)
	return l, nil
}
func (f *fake) ListenTLS(string, string) (net.Listener, error) {
	if f.tls {
		return &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}, nil
	}
	return nil, errors.New("HTTPS is not enabled on this tailnet")
}
func (f *fake) Status(context.Context) (*ipnstate.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status, nil
}
func (f *fake) WhoIs(context.Context, string) (*apitype.WhoIsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.who == nil {
		return nil, errors.New("no such peer")
	}
	return f.who, nil
}
func (f *fake) Login(context.Context) error  { return nil }
func (f *fake) Logout(context.Context) error { f.out = true; return nil }
func (f *fake) Rename(_ context.Context, h string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.renamed = h
	return nil
}
func (f *fake) Watch(ctx context.Context) (watcher, error) { return blockWatcher{ctx}, nil }
func (f *fake) Cert(context.Context, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.certs++
	return nil
}

type blockWatcher struct{ ctx context.Context }

func (w blockWatcher) Next() (ipn.Notify, error) { <-w.ctx.Done(); return ipn.Notify{}, w.ctx.Err() }
func (w blockWatcher) Close() error              { return nil }

func running(owner tailcfg.UserID) *ipnstate.Status {
	return &ipnstate.Status{BackendState: "Running",
		Self: &ipnstate.PeerStatus{UserID: owner, DNSName: "atlantis.tail1234.ts.net."},
		User: map[tailcfg.UserID]tailcfg.UserProfile{owner: {LoginName: "me@example.com"}}}
}

// get sends a request through the fake's :80 listener.
func (f *fake) get(t *testing.T) (int, string) {
	t.Helper()
	var l *pipeListener
	for deadline := time.Now().Add(2 * time.Second); l == nil; {
		f.mu.Lock()
		if len(f.ls) > 0 {
			l = f.ls[0]
		}
		f.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("no listener")
		}
		time.Sleep(5 * time.Millisecond)
	}
	client := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		l.conns <- b
		return a, nil
	}}}
	resp, err := client.Get("http://atlantis/whoami")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestNodeAdmitsAndPersists(t *testing.T) {
	dir := t.TempDir()
	statuses := make(chan Status, 32)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := identity.Policy{}.From(r)
		if err != nil {
			http.Error(w, err.Error(), 403)
			return
		}
		io.WriteString(w, p.Kind+" "+p.Login)
	})
	n, err := New(dir, handler, func(s Status) { statuses <- s }, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	f := &fake{status: running(42), who: who(42)}
	n.newDrive = func(Config, string) backend { return f }
	if err := n.Enable(Config{Hostname: "bad name"}, ""); err == nil {
		t.Fatal("hostname validated")
	}
	if err := n.Enable(Config{Hostname: "atlantis"}, ""); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Second); n.Status().State != "running"; {
		if time.Now().After(deadline) {
			t.Fatalf("status %+v", n.Status())
		}
		time.Sleep(5 * time.Millisecond)
	}
	st := n.Status()
	if st.DNSName != "atlantis.tail1234.ts.net" || st.Account.LoginName != "me@example.com" {
		t.Fatalf("status %+v", st)
	}
	for deadline := time.Now().Add(2 * time.Second); n.Status().HTTPS.State != "unavailable"; {
		if time.Now().After(deadline) {
			t.Fatal("HTTPS should be unavailable without tailnet HTTPS")
		}
		time.Sleep(5 * time.Millisecond)
	}

	if code, body := f.get(t); code != 200 || body != "tailscale me@example.com" {
		t.Fatalf("owner: %d %q", code, body)
	}
	f.mu.Lock()
	f.who = who(7)
	f.mu.Unlock()
	if code, _ := f.get(t); code != 403 {
		t.Fatalf("another account: %d", code)
	}
	// While an accounts file decides, every identified caller goes on.
	file := true
	n.SetAdmitAll(func() bool { return file })
	if code, body := f.get(t); code != 200 || body != "tailscale "+who(7).UserProfile.LoginName {
		t.Fatalf("accounts file: %d %q", code, body)
	}
	file = false
	if code, _ := f.get(t); code != 403 {
		t.Fatalf("no accounts file: %d", code)
	}
	n.Enable(Config{AllowTailnetMembers: true}, "") // while running: only who may connect
	if code, _ := f.get(t); code != 200 {
		t.Fatalf("members allowed: %d", code)
	}
	if err := n.Rename(context.Background(), "harbour"); err != nil || f.renamed != "harbour" {
		t.Fatalf("rename %v", err)
	}

	// With tailnet HTTPS, the certificate is fetched up front, then HTTPS is
	// available.
	n.Close()
	n, _ = New(t.TempDir(), handler, nil, t.Logf)
	ft := &fake{status: running(42), who: who(42), tls: true}
	n.newDrive = func(Config, string) backend { return ft }
	n.Enable(Config{}, "")
	for deadline := time.Now().Add(3 * time.Second); n.Status().HTTPS.State != "available"; {
		if time.Now().After(deadline) {
			t.Fatalf("https %+v", n.Status().HTTPS)
		}
		time.Sleep(5 * time.Millisecond)
	}
	ft.mu.Lock()
	if ft.certs != 1 || n.Status().HTTPS.URL != "https://atlantis.tail1234.ts.net" {
		t.Fatalf("certs %d, %+v", ft.certs, n.Status().HTTPS)
	}
	ft.mu.Unlock()
	n.Close()

	// Enabled is remembered: a new node resumes.
	n.Close()
	n2, err := New(dir, handler, nil, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	f2 := &fake{status: running(42), who: who(42)}
	var got Config
	n2.newDrive = func(c Config, _ string) backend { got = c; return f2 }
	if err := n2.Resume(); err != nil {
		t.Fatal(err)
	}
	if got.Hostname != "harbour" || !got.AllowTailnetMembers {
		t.Fatalf("resumed with %+v", got)
	}
	if err := n2.Disable(context.Background(), true); err != nil || !f2.out || !f2.closed {
		t.Fatalf("logout %v", err)
	}
	if n2.Status().State != "disabled" {
		t.Fatal("disabled")
	}
	n3, _ := New(dir, handler, nil, t.Logf)
	n3.newDrive = func(Config, string) backend { t.Fatal("a disabled node doesn't start"); return nil }
	n3.Resume()
}

// Dial goes out through the node only while it runs with Outbound on, which
// a call on a running node changes (API revision 32).
func TestNodeDial(t *testing.T) {
	n, err := New(t.TempDir(), http.NotFoundHandler(), nil, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	f := &fake{status: running(42), who: who(42)}
	n.newDrive = func(Config, string) backend { return f }
	ctx := context.Background()
	if _, err := n.Dial(ctx, "tcp", "x:1"); err != ErrOff {
		t.Fatalf("off: %v", err)
	}
	if err := n.Enable(Config{Hostname: "atlantis"}, ""); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Second); n.Status().State != "running"; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("status %+v", n.Status())
		}
	}
	if _, err := n.Dial(ctx, "tcp", "x:1"); err != ErrNoOutbound || n.Status().Outbound {
		t.Fatalf("outbound off: %v %+v", err, n.Status())
	}
	n.Enable(Config{Outbound: true}, "")
	if c, err := n.Dial(ctx, "tcp", "studio.tail1234.ts.net:7297"); err != nil || !n.Status().Outbound {
		t.Fatalf("outbound on: %v %+v", err, n.Status())
	} else {
		c.Close()
	}
	if len(f.dialed) != 1 || f.dialed[0] != "tcp studio.tail1234.ts.net:7297" {
		t.Errorf("dialed %v", f.dialed)
	}
	n.Disable(ctx, false)
	if st := n.Status(); st.Outbound {
		t.Errorf("off, outbound shown: %+v", st)
	}
}
