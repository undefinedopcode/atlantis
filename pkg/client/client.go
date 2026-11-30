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
}

func (e Endpoint) String() string {
	if e.Socket != "" {
		return localString(e.Socket)
	}
	return e.URL
}

// ParseEndpoint reads -S: unix:///path, /path, ws(s)://host[:port],
// http(s)://host[:port], or host:port (ws://). A path on a URL is replaced
// by /api/control.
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
	u.Path, u.RawQuery = "/api/control", ""
	return Endpoint{URL: u.String()}, nil
}

// Conn is a control connection.
type Conn struct {
	ws      *websocket.Conn
	Welcome object
	timeout time.Duration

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
	opts := &websocket.DialOptions{Subprotocols: []string{Protocol}}
	// Behind an identity-aware proxy: the sign-in command's headers (before
	// the timeout starts: it may wait for a browser).
	authCmd := os.Getenv(AuthCommandEnv)
	if authCmd != "" && ep.Socket == "" {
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
	if ep.Socket != "" {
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
		if r.offers("ssh") && ep.Socket == "" {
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
		if hint := proxyRefusal(resp, target); err != nil && hint != "" && ep.Socket == "" {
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
	c := &Conn{ws: ws, timeout: o.Timeout, waiting: map[string]chan reply{}, done: make(chan struct{})}
	if o.Events > 0 {
		c.events = make(chan object, o.Events)
	}
	hello := object{"type": "hello", "api_revision": apiRevision, "api_min_revision": apiMinRevision,
		"client": object{"name": o.Name, "kind": o.Kind, "platform": "go"}}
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
