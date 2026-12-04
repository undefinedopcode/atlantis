// Package tailnet puts the server on a Tailscale network as its own node
// (tsnet), so clients reach it at https://<host>.<tailnet>.ts.net (port 443,
// a bare host in Rex's address syntax) or http://<host> (port 80).
//
// Callers are identified by WhoIs. By default only the account that enrolled
// the node gets in; tagged nodes and other accounts get 403, unless
// allow_tailnet_members is set. The node's settings live in
// <state>/tailscale.json, its keys in <state>/tailscale/.
package tailnet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"

	"github.com/undefinedopcode/atlantis/internal/identity"
)

// Config is what is kept across restarts.
type Config struct {
	Enabled             bool     `json:"enabled"`
	Hostname            string   `json:"hostname"`
	AllowTailnetMembers bool     `json:"allow_tailnet_members"`
	AdvertiseTags       []string `json:"advertise_tags,omitempty"`
	ControlURL          string   `json:"control_url,omitempty"`
	// Outbound lets local programs connect to tailnet devices through the
	// node (Dial; API revision 32).
	Outbound bool `json:"outbound,omitempty"`
}

// Status is what clients see (server.status .tailscale, and the
// tailscale_status_changed event).
type Status struct {
	State               string   `json:"state"` // disabled, starting, needs_login, needs_machine_approval, running
	Error               string   `json:"error,omitempty"`
	Hostname            string   `json:"hostname,omitempty"`
	DNSName             string   `json:"dns_name,omitempty"`
	AuthURL             string   `json:"auth_url,omitempty"`
	Account             *Account `json:"account,omitempty"`
	TailnetName         string   `json:"tailnet_name,omitempty"`
	AllowTailnetMembers bool     `json:"allow_tailnet_members"`
	Outbound            bool     `json:"outbound,omitempty"`
	Tags                []string `json:"tags,omitempty"`
	HTTPS               *HTTPS   `json:"https,omitempty"`
}

type Account struct {
	LoginName string `json:"login_name"`
}

type HTTPS struct {
	State string `json:"state"` // pending, available, unavailable
	URL   string `json:"url,omitempty"`
}

var hostnameRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// Validate checks a config's hostname and tags.
func Validate(c Config) error {
	if c.Hostname != "" && !hostnameRE.MatchString(c.Hostname) {
		return errors.New("hostname must be one DNS label: 1 to 63 letters, digits or hyphens")
	}
	for _, t := range c.AdvertiseTags {
		if err := tailcfg.CheckTag(t); err != nil {
			return err
		}
	}
	return nil
}

// Node is the server's Tailscale presence: off, or one running generation.
type Node struct {
	op       sync.Mutex // one operation (enable, disable, …) at a time
	mu       sync.Mutex
	dir      string
	handler  http.Handler
	config   Config
	status   Status
	active   *generation
	closed   bool
	changed  func(Status)
	logf     func(string, ...any)
	newDrive func(Config, string) backend
	admitAll func() bool // whether every identified caller goes on (an accounts file decides)
}

// SetAdmitAll lets every caller Tailscale identifies through while f says
// so: an accounts file then decides who may connect.
func (n *Node) SetAdmitAll(f func() bool) {
	n.mu.Lock()
	n.admitAll = f
	n.mu.Unlock()
}

type generation struct {
	drive   backend
	ctx     context.Context
	cancel  context.CancelFunc
	servers []*http.Server
	owner   tailcfg.UserID
	https   string
}

// New makes a node serving handler, from the settings in dir (if any). It
// starts nothing: call Resume to bring back a node that was enabled.
// changed is told of every status change.
func New(dir string, handler http.Handler, changed func(Status), logf func(string, ...any)) (*Node, error) {
	n := &Node{dir: dir, handler: handler, changed: changed, logf: logf, status: Status{State: "disabled"}}
	if n.logf == nil {
		n.logf = func(string, ...any) {}
	}
	n.newDrive = func(c Config, authKey string) backend { return newTSNet(dir, c, authKey, n.logf) }
	if dir != "" {
		data, err := os.ReadFile(filepath.Join(dir, "tailscale.json"))
		switch {
		case err == nil:
			if err := json.Unmarshal(data, &n.config); err != nil {
				return nil, fmt.Errorf("tailscale.json: %w", err)
			}
			if err := Validate(n.config); err != nil {
				return nil, fmt.Errorf("tailscale.json: %w", err)
			}
			n.status.AllowTailnetMembers = n.config.AllowTailnetMembers
			n.status.Outbound = false // while it's off
		case !os.IsNotExist(err):
			return nil, err
		}
	}
	return n, nil
}

// Resume starts the node if it was enabled when the server last ran.
func (n *Node) Resume() error {
	n.mu.Lock()
	c := n.config
	n.mu.Unlock()
	if !c.Enabled {
		return nil
	}
	return n.Enable(c, "")
}

// Status is the current status.
func (n *Node) Status() Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.status
	s.Tags = append([]string(nil), s.Tags...)
	return s
}

func (n *Node) publishLocked(s Status) {
	if reflect.DeepEqual(s, n.status) {
		return
	}
	n.status = s
	if n.changed != nil {
		go n.changed(s) // off the node's locks
	}
}

func (n *Node) save(c Config) error {
	if n.dir == "" {
		return errors.New("Tailscale needs a state directory")
	}
	if err := os.MkdirAll(n.dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(n.dir, "tailscale.json")
	if err := os.WriteFile(path+".tmp", append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// Enable starts the node, or, if it is running, updates who may connect.
// authKey (optional) enrols it without an interactive login.
func (n *Node) Enable(c Config, authKey string) error {
	if err := Validate(c); err != nil {
		return err
	}
	n.op.Lock()
	defer n.op.Unlock()
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return errors.New("the server is shutting down")
	}
	if n.active != nil {
		updated := n.config
		updated.AllowTailnetMembers = c.AllowTailnetMembers
		updated.Outbound = c.Outbound
		n.mu.Unlock()
		if err := n.save(updated); err != nil {
			return err
		}
		n.mu.Lock()
		n.config = updated
		s := n.status
		s.AllowTailnetMembers = updated.AllowTailnetMembers
		s.Outbound = updated.Outbound
		n.publishLocked(s)
		n.mu.Unlock()
		return nil
	}
	if c.Hostname == "" {
		c.Hostname = n.config.Hostname
	}
	if c.Hostname == "" {
		c.Hostname = "atlantis"
	}
	n.mu.Unlock()
	c.Enabled = true
	if err := n.save(c); err != nil {
		return err
	}
	d := n.newDrive(c, authKey)
	if err := d.Start(); err != nil {
		d.Close()
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	g := &generation{drive: d, ctx: ctx, cancel: cancel, https: "pending"}
	n.mu.Lock()
	n.config, n.active = c, g
	n.publishLocked(Status{State: "starting", Hostname: c.Hostname, AllowTailnetMembers: c.AllowTailnetMembers, Outbound: c.Outbound,
		HTTPS: &HTTPS{State: "pending"}})
	n.mu.Unlock()
	go n.watch(g)
	go n.serve(g, false)
	go n.serve(g, true)
	return nil
}

// Why Dial can't: the node is off, isn't running yet, or doesn't let
// local programs out.
var (
	ErrOff        = errors.New("turn on Tailscale before connecting to a tailnet device")
	ErrNotRunning = errors.New("Tailscale isn't running yet; try again once it is")
	ErrNoOutbound = errors.New("turn on outbound connections for Tailscale before connecting to a tailnet device")
)

// Dial connects to addr on the tailnet through the node, for a program on
// the server's machine; only while the node is running with Outbound on.
func (n *Node) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	n.mu.Lock()
	g, st, out := n.active, n.status.State, n.config.Outbound
	n.mu.Unlock()
	switch {
	case g == nil:
		return nil, ErrOff
	case st != "running":
		return nil, ErrNotRunning
	case !out:
		return nil, ErrNoOutbound
	}
	return g.drive.Dial(ctx, network, addr)
}

// Disable stops the node; logout also forgets its enrolment.
func (n *Node) Disable(ctx context.Context, logout bool) error {
	n.op.Lock()
	defer n.op.Unlock()
	n.mu.Lock()
	g, c := n.active, n.config
	n.mu.Unlock()
	if g == nil && !c.Enabled {
		return nil
	}
	if logout && g != nil {
		if err := g.drive.Logout(ctx); err != nil {
			return err
		}
	}
	c.Enabled = false
	if err := n.save(c); err != nil {
		return err
	}
	n.mu.Lock()
	n.config, n.active = c, nil
	n.publishLocked(Status{State: "disabled", AllowTailnetMembers: c.AllowTailnetMembers})
	n.mu.Unlock()
	if g != nil {
		return n.stop(g)
	}
	return nil
}

// Login starts an interactive login; the status gets its auth_url.
func (n *Node) Login(ctx context.Context) error {
	g, err := n.current()
	if err != nil {
		return err
	}
	if err := g.drive.Login(ctx); err != nil {
		return err
	}
	n.refresh(g)
	return nil
}

// Rename changes the node's hostname.
func (n *Node) Rename(ctx context.Context, hostname string) error {
	if hostname == "" {
		return errors.New("hostname is required")
	}
	if err := Validate(Config{Hostname: hostname}); err != nil {
		return err
	}
	n.op.Lock()
	defer n.op.Unlock()
	n.mu.Lock()
	g, c := n.active, n.config
	n.mu.Unlock()
	if g == nil {
		return errors.New("Tailscale is not enabled")
	}
	if err := g.drive.Rename(ctx, hostname); err != nil {
		return err
	}
	c.Hostname = hostname
	if err := n.save(c); err != nil {
		return err
	}
	n.mu.Lock()
	n.config = c
	n.mu.Unlock()
	n.refresh(g)
	return nil
}

func (n *Node) current() (*generation, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.active == nil {
		return nil, errors.New("Tailscale is not enabled")
	}
	return n.active, nil
}

// Close stops the node, leaving it enabled for next time.
func (n *Node) Close() {
	n.op.Lock()
	defer n.op.Unlock()
	n.mu.Lock()
	n.closed = true
	g := n.active
	n.active = nil
	n.mu.Unlock()
	if g != nil {
		n.stop(g)
	}
}

func (n *Node) stop(g *generation) error {
	g.cancel()
	n.mu.Lock()
	servers := g.servers
	n.mu.Unlock()
	for _, s := range servers {
		s.Close()
	}
	return g.drive.Close()
}

// refresh reads the node's state into the status.
func (n *Node) refresh(g *generation) {
	ctx, cancel := context.WithTimeout(g.ctx, 5*time.Second)
	defer cancel()
	st, err := g.drive.Status(ctx)
	if err != nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.active != g {
		return
	}
	if st.Self != nil {
		g.owner = st.Self.UserID
	}
	s := publicStatus(st, n.config, g.https)
	s.Error = n.status.Error
	n.publishLocked(s)
}

func publicStatus(st *ipnstate.Status, c Config, https string) Status {
	s := Status{State: "starting", Hostname: c.Hostname, AllowTailnetMembers: c.AllowTailnetMembers, Outbound: c.Outbound, HTTPS: &HTTPS{State: https},
		AuthURL: st.AuthURL}
	switch st.BackendState {
	case "Running":
		s.State = "running"
	case "NeedsLogin":
		s.State = "needs_login"
	case "NeedsMachineAuth":
		s.State = "needs_machine_approval"
	}
	if st.Self != nil {
		s.DNSName = strings.TrimSuffix(st.Self.DNSName, ".")
		if u, ok := st.User[st.Self.UserID]; ok && u.LoginName != "" {
			s.Account = &Account{LoginName: u.LoginName}
		}
		if st.Self.Tags != nil {
			s.Tags = st.Self.Tags.AsSlice()
		}
	}
	if st.CurrentTailnet != nil {
		s.TailnetName = st.CurrentTailnet.Name
	}
	if s.DNSName != "" && https == "available" {
		s.HTTPS.URL = "https://" + s.DNSName
	}
	return s
}

// watch follows the node's IPN bus, refreshing the status on each change.
func (n *Node) watch(g *generation) {
	for g.ctx.Err() == nil {
		n.refresh(g)
		if w, err := g.drive.Watch(g.ctx); err == nil {
			for {
				msg, err := w.Next()
				if err != nil {
					break
				}
				if msg.ErrMessage != nil {
					n.mu.Lock()
					if n.active == g {
						s := n.status
						s.Error = *msg.ErrMessage
						n.publishLocked(s)
					}
					n.mu.Unlock()
				}
				n.refresh(g)
			}
			w.Close()
		}
		select {
		case <-g.ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// serve answers on :80, or :443 with the node's Tailscale certificate (which
// needs HTTPS enabled on the tailnet).
func (n *Node) serve(g *generation, secure bool) {
	var l net.Listener
	var err error
	if secure {
		l, err = g.drive.ListenTLS("tcp", ":443")
	} else {
		l, err = g.drive.Listen("tcp", ":80")
	}
	if err == nil {
		hs := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: n.admit(g)}
		n.mu.Lock()
		if n.active != g {
			n.mu.Unlock()
			l.Close()
			return
		}
		g.servers = append(g.servers, hs)
		n.mu.Unlock()
		if secure {
			go n.prefetchCert(g)
		}
		err = hs.Serve(l)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) && g.ctx.Err() == nil {
		n.logf("tailscale listener (%s): %v", map[bool]string{true: ":443", false: ":80"}[secure], err)
		if secure {
			n.mu.Lock()
			if n.active == g {
				g.https = "unavailable"
			}
			n.mu.Unlock()
			n.refresh(g)
		}
	}
}

// prefetchCert gets the HTTPS certificate once the node knows its name, so
// the first client doesn't wait on (or fail during) its issue. HTTPS is
// reported available once it is in hand.
func (n *Node) prefetchCert(g *generation) {
	for g.ctx.Err() == nil {
		n.mu.Lock()
		name := n.status.DNSName
		running := n.active == g && n.status.State == "running"
		n.mu.Unlock()
		if running && name != "" {
			ctx, cancel := context.WithTimeout(g.ctx, 3*time.Minute)
			err := g.drive.Cert(ctx, name)
			cancel()
			n.mu.Lock()
			if n.active == g {
				g.https = "available"
				if err != nil {
					g.https = "unavailable"
				}
			}
			n.mu.Unlock()
			if err != nil {
				n.logf("tailscale: HTTPS certificate for %s: %v (is HTTPS enabled for the tailnet?)", name, err)
			}
			n.refresh(g)
			return
		}
		select {
		case <-g.ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// admit identifies each caller and lets in only those allowed.
func (n *Node) admit(g *generation) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, err := g.drive.WhoIs(r.Context(), r.RemoteAddr)
		if err != nil {
			http.Error(w, "the Tailscale caller could not be identified", http.StatusForbidden)
			return
		}
		n.mu.Lock()
		current, owner, allow, all := n.active == g, g.owner, n.config.AllowTailnetMembers, n.admitAll
		n.mu.Unlock()
		if all != nil && all() {
			allow = true
		}
		if !current {
			http.Error(w, "Tailscale is disabled", http.StatusServiceUnavailable)
			return
		}
		p, err := Identify(who, owner, allow)
		if err != nil {
			n.logf("tailscale: refused %s: %v", r.RemoteAddr, err)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		n.handler.ServeHTTP(w, r.WithContext(identity.With(r.Context(), p)))
	})
}

// Identify makes a principal from a WhoIs answer. Without allow, only the
// node's owner is admitted, and never from a tagged node (tags stand for
// machines, not the owner).
func Identify(who *apitype.WhoIsResponse, owner tailcfg.UserID, allow bool) (identity.Principal, error) {
	if who == nil || who.Node == nil {
		return identity.Principal{}, errors.New("unidentified caller")
	}
	if !allow && (owner == 0 || who.Node.User != owner || len(who.Node.Tags) > 0) {
		return identity.Principal{}, errors.New("not the account that enrolled this server")
	}
	node, _, _ := strings.Cut(who.Node.Name, ".")
	p := identity.Principal{Kind: "tailscale", Node: node, Tags: append([]string(nil), who.Node.Tags...)}
	if who.UserProfile != nil && len(who.Node.Tags) == 0 {
		p.User = fmt.Sprint(who.UserProfile.ID)
		p.Login = who.UserProfile.LoginName
	} else {
		// A tagged node is its own principal.
		p.User = "node:" + fmt.Sprint(who.Node.StableID)
	}
	return p, nil
}
