// Package client speaks the Rex control protocol to a server, as the
// command line does: one connection, requests answered in turn, events
// kept for whoever wants them.
package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// Protocol is the control connection's WebSocket subprotocol.
const Protocol = "rex.control.v1"

const (
	apiRevision    = 18
	apiMinRevision = 8
	// MaxRevision is the newest API revision this package knows of.
	MaxRevision = 32
)

type object = map[string]any

// Error is a server's error reply, or the connection's.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e.Code == "" {
		return e.Message
	}
	return e.Message + " (" + e.Code + ")"
}

// ServerMessage is the server's message alone, without its code.
func (e *Error) ServerMessage() string { return e.Message }

// Is lets errors.Is match a code: errors.Is(err, &Error{Code: "conflict"}).
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code && (t.Message == "" || t.Message == e.Message)
}

// Code is an error's Rex code, or "".
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// DialError: nobody answered at the endpoint (or not as a Rex server).
type DialError struct {
	Endpoint Endpoint
	Err      error
}

func (e *DialError) Error() string {
	// The innermost reason: "connection refused", not the HTTP request's.
	reason := e.Err
	var se *SSHError
	if errors.As(e.Err, &se) {
		return se.Error() // the far end's own words
	}
	var op *net.OpError
	if errors.As(e.Err, &op) {
		reason = op.Err
	}
	return fmt.Sprintf("no server at %s (%v)", e.Endpoint, reason)
}

func (e *DialError) Unwrap() error { return e.Err }

// Endpoint is where a server is.
type Endpoint struct {
	Socket string // a Unix socket path (on Windows, a pipe: \\.\pipe\NAME), or
	URL    string // a ws:// or wss:// URL of /api/control
	// Account is the account asked for (https://ACCOUNT@host), sent as a
	// rex.as.ACCOUNT subprotocol; "": the server's.
	Account string
	// SSH is an ssh:// endpoint's host (ssh.go); its Host is "" otherwise.
	SSH SSHTarget
}

// IsSSH reports whether the endpoint is reached over ssh.
func (e Endpoint) IsSSH() bool { return e.SSH.Host != "" }

func (e Endpoint) String() string {
	if e.IsSSH() {
		return e.SSH.String()
	}
	if e.Socket != "" {
		return localString(e.Socket)
	}
	if e.Account != "" {
		if u, err := url.Parse(e.URL); err == nil {
			u.User = url.User(e.Account)
			return u.String()
		}
	}
	return e.URL
}

// ParseEndpoint reads -S: unix:///path, /path, ws(s)://host[:port],
// http(s)://host[:port], ssh://[user@]host[:port][/socket], or host:port
// (ws://). A path on a URL is replaced by /api/control.
func ParseEndpoint(s, defaultSocket string) (Endpoint, error) {
	if ep, ok, err := parseLocal(s); ok {
		return ep, err
	}
	switch {
	case s == "":
		return Endpoint{Socket: defaultSocket}, nil
	case strings.HasPrefix(s, "unix://"):
		p := strings.TrimPrefix(s, "unix://")
		if !strings.HasPrefix(p, "/") {
			return Endpoint{}, fmt.Errorf("%s: the socket path must be absolute", s)
		}
		return Endpoint{Socket: p}, nil
	case strings.HasPrefix(s, "/"):
		return Endpoint{Socket: s}, nil
	case strings.HasPrefix(s, "ssh://"):
		return parseSSH(s)
	}
	if !strings.Contains(s, "://") {
		s = "ws://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return Endpoint{}, fmt.Errorf("%q is not a server address", s)
	}
	switch u.Scheme {
	case "http", "ws":
		u.Scheme = "ws"
	case "https", "wss":
		u.Scheme = "wss"
	default:
		return Endpoint{}, fmt.Errorf("%s: unknown scheme %s", s, u.Scheme)
	}
	if u.Port() == "" && u.Scheme == "ws" {
		u.Host = net.JoinHostPort(u.Hostname(), "51433")
	}
	account := ""
	if u.User != nil {
		account = u.User.Username()
		u.User = nil
	}
	u.Path, u.RawQuery = "/api/control", ""
	return Endpoint{URL: u.String(), Account: account}, nil
}

// Conn is a control connection.
type Conn struct {
	ws      *websocket.Conn
	Welcome object
	timeout time.Duration

	// How it was dialled, for its data streams (DialStream).
	target string
	opts   websocket.DialOptions

	mu      sync.Mutex
	next    int
	waiting map[string]chan reply
	events  chan object
	err     error
	done    chan struct{}
}

type reply struct {
	payload object
	err     error
}

// Options for Dial.
type Options struct {
	Name    string        // the client's name (default "atlantis")
	Kind    string        // its kind (default "cli": gone once disconnected)
	Timeout time.Duration // the connection and each request (0: 10s)
	Events  int           // events kept for Events(); 0: none

	// Revision is the API revision asked for (0: 18, what the command
	// line speaks); the server answers with the lower of it and its own.
	Revision int
	// Header goes with the WebSocket handshake (a bearer token, an
	// identity-aware proxy's headers).
	Header http.Header
	// HTTPClient makes the handshake to a URL endpoint: for a TLS
	// configuration of one's own (a certificate trusted by its hash).
	HTTPClient *http.Client
	// ReconnectToken is an earlier connection's (ReconnectToken()): the
	// server gives back the same client, if it still has it.
	ReconnectToken string
	// TailnetVia is the socket of a server on this machine: an endpoint on
	// the tailnet is reached through its Tailscale node first (when it has
	// one that lets local programs out), then directly.
	TailnetVia string
	// Manual leaves signing in to the caller: $ATLANTIS_AUTH_COMMAND isn't
	// run and ssh-agent's keys aren't tried, and a refusal comes back as a
	// *Refused, saying what the server would take.
	Manual bool
	// SSHStderr hears an ssh:// login: its prompts, the host's text (a Duo
	// push, Tailscale's check URL). nil: standard error, where ssh's own
	// prompts go to the terminal. A GUI sets SSH_ASKPASS in the environment
	// for the prompts themselves.
	SSHStderr io.Writer
	// SSHEnv is added to the environment ssh runs with, as NAME=value: a
	// GUI's SSH_ASKPASS, without its own children having it.
	SSHEnv []string
}

// Refused is a server turning a connection down (with Options.Manual).
type Refused struct {
	Endpoint Endpoint
	Status   int      // the HTTP status (401, 403…)
	Message  string   // the server's reason, if it gave one
	Code     string   // its code (account_unavailable…)
	Methods  []string // the sign-ins it offers: "ssh", "oidc"
	// Proxy is set when something in front of the server answered
	// (an identity-aware proxy's sign-in page): what it looked like.
	Proxy string
}

func (e *Refused) Error() string {
	switch {
	case e.Message != "":
		return fmt.Sprintf("%s: %s", e.Endpoint, e.Message)
	case e.Proxy != "":
		return fmt.Sprintf("%s: %s", e.Endpoint, e.Proxy)
	}
	return fmt.Sprintf("%s: refused (%d)", e.Endpoint, e.Status)
}

// Offers reports whether the server takes a sign-in method ("ssh", "oidc").
func (e *Refused) Offers(method string) bool {
	return refusal{Methods: e.Methods}.offers(method)
}

// Dial connects and says hello.
func Dial(ctx context.Context, ep Endpoint, o Options) (*Conn, error) {
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.Name == "" {
		o.Name = "atlantis"
	}
	if o.Kind == "" {
		o.Kind = "cli"
	}
	opts := &websocket.DialOptions{Subprotocols: []string{Protocol}, HTTPHeader: o.Header.Clone()}
	if ep.Account != "" {
		opts.Subprotocols = append(opts.Subprotocols, "rex.as."+ep.Account)
	}
	if ep.IsSSH() {
		// Logged in first, not under the dial's timeout: a person may be
		// answering it.
		stderr := o.SSHStderr
		if stderr == nil {
			stderr = os.Stderr
		}
		control, err := sshLogin(ctx, ep.SSH, stderr, o.SSHEnv)
		if err != nil {
			return nil, err // a login, not a server, failed
		}
		if control == "" && o.Timeout < SSHLoginTimeout {
			o.Timeout = SSHLoginTimeout // each connection logs in itself
		}
		t := ep.SSH
		opts.HTTPClient = &http.Client{Transport: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return dialSSH(t, control, stderr, o.SSHEnv)
			}}}
	} else if ep.Socket == "" {
		opts.HTTPClient = o.HTTPClient
		if u, err := url.Parse(ep.URL); err == nil && o.TailnetVia != "" && IsTailnetHost(u.Hostname()) {
			opts.HTTPClient = viaTailnet(o.HTTPClient, o.TailnetVia)
		}
	}
	// Behind an identity-aware proxy: the sign-in command's headers (before
	// the timeout starts: it may wait for a browser).
	authCmd := os.Getenv(AuthCommandEnv)
	if o.Manual {
		authCmd = ""
	}
	if authCmd != "" && ep.Socket == "" && !ep.IsSSH() {
		base, err := httpBase(ep)
		if err != nil {
			return nil, err
		}
		if opts.HTTPHeader, err = RunAuthCommand(ctx, authCmd, base); err != nil {
			return nil, fmt.Errorf("%s: %w", ep, err)
		}
	}
	dctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	target := ep.URL
	if ep.IsSSH() {
		target = "ws://localhost/api/control"
	} else if ep.Socket != "" {
		sock := ep.Socket
		opts.HTTPClient = &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return DialLocal(ctx, sock)
			}}}
		target = "ws://localhost/api/control"
	}
	ws, resp, err := websocket.Dial(dctx, target, opts)
	if err != nil && resp != nil {
		// Refused, with the server's reason ({error, code}).
		var r refusal
		if resp.Body != nil {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			json.Unmarshal(data, &r)
		}
		if o.Manual {
			return nil, &Refused{Endpoint: ep, Status: resp.StatusCode, Message: r.Error, Code: r.Code,
				Methods: r.Methods, Proxy: proxyRefusal(resp, target)}
		}
		if r.offers("ssh") && ep.Socket == "" && !ep.IsSSH() {
			// Signing in might help: with ssh-agent's keys (not under the
			// dial's timeout: a certificate login may wait for a browser),
			// then a new timeout for the connection.
			token, _, serr := SignInSSH(ctx, ep, opts.HTTPClient)
			if serr != nil {
				return nil, fmt.Errorf("%s: %s; signing in: %w", ep, r.Error, serr)
			}
			rctx, rcancel := context.WithTimeout(ctx, o.Timeout)
			defer rcancel()
			dctx = rctx
			if opts.HTTPHeader == nil {
				opts.HTTPHeader = http.Header{}
			}
			opts.HTTPHeader.Set("Authorization", "Bearer "+token)
			ws, resp, err = websocket.Dial(dctx, target, opts)
			r = refusal{}
			if err != nil && resp != nil && resp.Body != nil {
				data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
				json.Unmarshal(data, &r)
			}
		}
		if err != nil && r.Error != "" {
			if r.offers("oidc") && authCmd == "" {
				return nil, fmt.Errorf("%s: %s; this server takes OIDC sign-ins (as PuddleJumper does them): set %s to a command that prints an ID token for it",
					ep, r.Error, AuthCommandEnv)
			}
			return nil, fmt.Errorf("%s: %s", ep, r.Error)
		}
		if hint := proxyRefusal(resp, target); err != nil && hint != "" && ep.Socket == "" && !ep.IsSSH() {
			if authCmd != "" {
				return nil, fmt.Errorf("%s: %s, and didn't take the sign-in command's headers (%s)", ep, hint, AuthCommandEnv)
			}
			return nil, fmt.Errorf("%s: %s; set %s to a command that signs in through it", ep, hint, AuthCommandEnv)
		}
	}
	if err != nil {
		return nil, &DialError{Endpoint: ep, Err: err}
	}
	ws.SetReadLimit(256 << 20)
	c := &Conn{ws: ws, timeout: o.Timeout, waiting: map[string]chan reply{}, done: make(chan struct{}),
		target: target, opts: *opts}
	if o.Events > 0 {
		c.events = make(chan object, o.Events)
	}
	rev := o.Revision
	if rev <= 0 {
		rev = apiRevision
	}
	hello := object{"type": "hello", "api_revision": min(rev, MaxRevision), "api_min_revision": apiMinRevision,
		"client": object{"name": o.Name, "kind": o.Kind, "platform": "go"}}
	if o.ReconnectToken != "" {
		hello["reconnect_token"] = o.ReconnectToken
	}
	if err := c.write(dctx, hello); err != nil {
		ws.CloseNow()
		return nil, err
	}
	welcome, err := c.read(dctx)
	if err != nil {
		ws.CloseNow()
		return nil, fmt.Errorf("%s: no welcome: %w", ep, err)
	}
	if welcome["type"] != "welcome" {
		ws.CloseNow()
		if e, ok := welcome["error"].(map[string]any); ok {
			return nil, &Error{Code: str(e, "code"), Message: str(e, "message")}
		}
		return nil, fmt.Errorf("%s: no welcome: %v", ep, welcome)
	}
	c.Welcome = welcome
	go c.readLoop()
	return c, nil
}

// ClientID is this connection's id on the server.
func (c *Conn) ClientID() string {
	cw, _ := c.Welcome["client"].(map[string]any)
	return str(cw, "id")
}

// Revision is the API revision the server answered with.
func (c *Conn) Revision() int {
	n, _ := c.Welcome["api_revision"].(float64)
	return int(n)
}

// ReconnectToken gets this client back on a new connection, for a while
// after this one drops (Options.ReconnectToken).
func (c *Conn) ReconnectToken() string {
	cw, _ := c.Welcome["client"].(map[string]any)
	return str(cw, "reconnect_token")
}

// Resumed reports whether the server gave back the client a reconnect
// token named, attachments and all.
func (c *Conn) Resumed() bool {
	cw, _ := c.Welcome["client"].(map[string]any)
	b, _ := cw["resumed"].(bool)
	return b
}

// Server is the welcome's account of the server: name, version, host_id
// and instance_id (a new one each time it starts).
func (c *Conn) Server() map[string]any {
	s, _ := c.Welcome["server"].(map[string]any)
	return s
}

// Close ends the connection.
func (c *Conn) Close() error { return c.ws.Close(websocket.StatusNormalClosure, "") }

// Events delivers events (if Options.Events): the whole message, {type:
// "event", seq, payload: {type, payload}}. Closed when the connection ends.
func (c *Conn) Events() <-chan object { return c.events }

// Done is closed when the connection ends; Err says why.
func (c *Conn) Done() <-chan struct{} { return c.done }

func (c *Conn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// DataPath is where data streams are opened.
const DataPath = "/api/data"

// DialStream opens a data stream (/api/data) on the connection's server,
// as the connection was opened (TLS, headers, a sign-in's token, the
// account), speaking protocol (rex.data.terminal.v1, rex.data.bytes.v1).
func (c *Conn) DialStream(ctx context.Context, protocol string) (*websocket.Conn, error) {
	opts := c.opts
	opts.Subprotocols = []string{protocol}
	for _, p := range c.opts.Subprotocols {
		if strings.HasPrefix(p, "rex.as.") {
			opts.Subprotocols = append(opts.Subprotocols, p)
		}
	}
	opts.HTTPHeader = c.opts.HTTPHeader.Clone()
	target := strings.TrimSuffix(c.target, "/api/control") + DataPath
	ws, _, err := websocket.Dial(ctx, target, &opts)
	if err != nil {
		return nil, err
	}
	ws.SetReadLimit(16 << 20)
	return ws, nil
}

// Go sends a request without waiting for its answer, which goes to done
// (if not nil) when it comes, from a goroutine of its own. Requests are
// sent in the order Go and Call are called, and the server handles a
// connection's in order: a terminal's input, say, a key at a time.
func (c *Conn) Go(method string, payload object, done func(object, error)) {
	if payload == nil {
		payload = object{}
	}
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		if done != nil {
			go done(nil, err)
		}
		return
	}
	c.next++
	id := strconv.Itoa(c.next)
	ch := make(chan reply, 1)
	c.waiting[id] = ch
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	err := c.write(ctx, object{"type": "request", "id": id, "method": method, "payload": payload})
	cancel()
	if err != nil {
		c.forget(id)
		if done != nil {
			go done(nil, err)
		}
		return
	}
	go func() {
		var r reply
		select {
		case r = <-ch:
		case <-time.After(c.timeout):
			c.forget(id)
			r.err = &Error{Code: "timeout", Message: method + ": no answer in time"}
		}
		if done != nil {
			done(r.payload, r.err)
		}
	}()
}

// Call sends a request and waits for its answer.
func (c *Conn) Call(ctx context.Context, method string, payload object) (object, error) {
	return c.CallTimeout(ctx, method, payload, c.timeout)
}

// CallTimeout is Call with a timeout of its own (0: none).
func (c *Conn) CallTimeout(ctx context.Context, method string, payload object, d time.Duration) (object, error) {
	if payload == nil {
		payload = object{}
	}
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return nil, err
	}
	c.next++
	id := strconv.Itoa(c.next)
	ch := make(chan reply, 1)
	c.waiting[id] = ch
	c.mu.Unlock()
	if d > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d)
		defer cancel()
	}
	if err := c.write(ctx, object{"type": "request", "id": id, "method": method, "payload": payload}); err != nil {
		c.forget(id)
		return nil, err
	}
	select {
	case r := <-ch:
		return r.payload, r.err
	case <-ctx.Done():
		c.forget(id)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, &Error{Code: "timeout", Message: method + ": no answer in time"}
		}
		return nil, ctx.Err()
	}
}

func (c *Conn) forget(id string) {
	c.mu.Lock()
	delete(c.waiting, id)
	c.mu.Unlock()
}

func (c *Conn) write(ctx context.Context, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.ws.Write(ctx, websocket.MessageText, data)
}

func (c *Conn) read(ctx context.Context) (object, error) {
	_, data, err := c.ws.Read(ctx)
	if err != nil {
		return nil, err
	}
	var m object
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("a message that isn't JSON: %w", err)
	}
	return m, nil
}

func (c *Conn) readLoop() {
	var err error
	for {
		var m object
		if m, err = c.read(context.Background()); err != nil {
			break
		}
		switch m["type"] {
		case "response":
			c.mu.Lock()
			ch := c.waiting[str(m, "id")]
			delete(c.waiting, str(m, "id"))
			c.mu.Unlock()
			if ch == nil {
				continue
			}
			p, _ := m["payload"].(map[string]any)
			if e, ok := m["error"].(map[string]any); ok {
				ch <- reply{err: &Error{Code: str(e, "code"), Message: str(e, "message")}}
			} else {
				ch <- reply{payload: p}
			}
		case "event":
			if c.events != nil {
				select {
				case c.events <- m:
				default: // nobody keeping up: dropped
				}
			}
		}
	}
	if websocket.CloseStatus(err) == websocket.StatusNormalClosure {
		err = &Error{Code: "closed", Message: "the server closed the connection"}
	} else {
		err = &Error{Code: "closed", Message: "the connection ended: " + err.Error()}
	}
	c.mu.Lock()
	c.err = err
	for id, ch := range c.waiting {
		ch <- reply{err: err}
		delete(c.waiting, id)
	}
	c.mu.Unlock()
	if c.events != nil {
		close(c.events)
	}
	close(c.done)
}

func str(o object, k string) string { v, _ := o[k].(string); return v }
