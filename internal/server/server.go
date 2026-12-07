// Package server serves the Rex protocol: the control channel
// (/api/control, rex.control.v1, JSON) and the data channel (/api/data,
// rex.data.terminal.v1, binary), over the session model and terminal blocks.
//
// One mutex guards the server's state. Requests are handled under it, in
// order per connection; events are queued to each connection in the order
// they happen, interleaved with responses.
package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/undefinedopcode/atlantis/internal/accounts"
	"github.com/undefinedopcode/atlantis/internal/identity"
	"github.com/undefinedopcode/atlantis/internal/proxyauth"
	"github.com/undefinedopcode/atlantis/pkg/config"
	"github.com/undefinedopcode/atlantis/pkg/model"
	"github.com/undefinedopcode/atlantis/pkg/resume"
	"github.com/undefinedopcode/atlantis/pkg/sshauth"
)

const (
	controlProtocol  = "rex.control.v1"
	terminalProtocol = "rex.data.terminal.v1"

	apiRevision    = 32
	apiMinRevision = 8

	maxMessage = 1 << 20
	// A lost control or data connection can be resumed this long.
	resumeWindow = 60 * time.Second

	Version = "0.1.0"
)

type object = map[string]any

// Options configure a server.
type Options struct {
	Shell    string
	Identity identity.Policy
	Logf     func(format string, a ...any)
	// Trace, if set, gets every control message, in and out (trace.go).
	Trace io.Writer
	// ConfigPath is the Lua configuration (init.lua); empty: none.
	ConfigPath string
	// StateDir keeps hosts.json (and sessions.json); empty: hosts can't
	// be saved.
	StateDir string
	// Persist keeps sessions across restarts (see persist.go).
	Persist bool
	// ProgramResume takes programs' resume reports (OSC 7577) and, on
	// restore, starts them again (resume.go).
	ProgramResume bool
	// Browser, if set, is BROWSER in new terminals (atlantis-open, which
	// opens links on the app's computer, as Rex's rex-open).
	Browser string
	// Endpoint, if set, is REX_SERVER in new terminals, as Rex sets it: the
	// server's own local endpoint (unix:///path), so a program reaches the
	// server it runs in, whatever others there are.
	Endpoint string
	// ResumeHelper runs a resumed command in a restored shell: it is
	// typed, with a file holding {argv, cwd}, at the shell's prompt.
	ResumeHelper []string
	// NoFS leaves out the fs block (fs.go), so rex cp can't copy files to
	// or from this machine.
	NoFS bool
	// Stop ends the process (server.stop); nil: it can't be stopped so.
	Stop func()
	// AccountsPath is the accounts file (accounts.go); empty: none. A
	// missing file is no policy unless AccountsRequired.
	AccountsPath     string
	AccountsRequired bool
	// AuthorizedKeysPath is the SSH keys that sign in as this account over
	// http(s) (sshauth.go); empty: none. A missing file is no keys.
	AuthorizedKeysPath string
	// TrustedCAKeysPath is SSH CAs whose user certificates may sign in;
	// RevokedKeysPath, keys (and CAs) that may not. Empty or missing: none.
	TrustedCAKeysPath string
	RevokedKeysPath   string
	// ProxyConfigPath is the auth proxy's configuration (proxyauth.go):
	// whose tokens the proxy listener takes. Empty or missing: none.
	ProxyConfigPath string
	ProxyClient     *http.Client // fetches the issuer's keys; nil: the default
	// OIDCConfigPath is the identity providers whose ID tokens sign in
	// (oidc.go). Empty or missing: none.
	OIDCConfigPath string
	// ExitEmpty: Empty() reports when the last session has gone.
}

// Server is a Rex server.
type Server struct {
	mu          sync.Mutex
	opts        Options
	hostID      string
	instanceID  string
	started     time.Time
	sessions    []*model.Session
	clients     map[string]*client // by reconnect token
	tickets     map[string]*ticket
	idempotency map[idempotencyID]idempotencyEntry // idempotency keys (API revision 26)
	calls       map[string]*pendingCall            // waiting for client.reply
	cfg         *config.Config
	cfgGen      uint64
	cfgErr      error // the last load's failure, if it failed
	// resumeRules: which programs may be resumed (built-in ones until the
	// configuration loads).
	resumeRules atomic.Pointer[resume.Rules]
	cfgHash     string // the file's hash at the last load, even a failed one
	hostsHash   string
	shells      map[string]string  // each terminal block's shell, for restoring
	envs        map[string]termEnv // each terminal block's env option, for restoring

	// SSH agents for terminals (agent.go).
	agentOnce    sync.Once
	agentPath    string
	agentErr     error
	agentTunnels map[string]string // each session's agent tunnel's socket
	ambientAgent string            // the server's own SSH_AUTH_SOCK
	lastSaved    []byte
	stopSaving   chan struct{}
	streams      map[string]*dataStream  // by resume token
	batches      map[string]*uploadBatch // uploads in progress, by batch or ref
	closed       bool
	discard      bool // server.stop discard: no sessions kept for the next start
	pump         *pump
	lastFocus    map[string]string       // session → focused block, for focus in/out
	undo         map[string][]*held      // each client's undoable closes, oldest first
	history      map[string][]focusEntry // focus history, by historyKey, newest first
	historyStamp uint64
	lines        map[string][]claim  // each block's line of claimants (owner.go)
	handBacks    map[string]handBack // blocks to return to an owner that reconnects
	shapes       map[string]*shape   // each session's windows and blocks at the last look (shape.go)
	portScan     *portScanner        // what the port scans have seen (ports.go)
	tailnet      Tailnet
	policy       *accounts.Policy    // the accounts file in force; nil: none (accounts.go)
	self         accounts.User       // the account this server runs as
	live         map[*live]struct{}  // admitted connections, for revoking
	listeners    func() []any        // server.status's listeners (API revision 12); nil: not told
	trust        *sshTrust           // SSH keys and CAs that may sign in (sshauth.go)
	proxy        *proxyauth.Verifier // the auth proxy's tokens (proxyauth.go); nil: none
	oidc         *oidcTrust          // native OIDC sign-in (oidc.go); nil: none
	signIns      map[string]*signIn  // SSH sign-ins by token
	challenges   sshauth.Challenges
}

// SetListeners tells the server what it listens on, for server.status.
func (s *Server) SetListeners(f func() []any) {
	s.mu.Lock()
	s.listeners = f
	s.mu.Unlock()
}

// New makes a server.
func New(o Options) *Server {
	if o.Shell == "" {
		o.Shell = defaultShell()
	}
	if o.Logf == nil {
		o.Logf = log.Printf
	}
	s := &Server{opts: o, hostID: uuid(), instanceID: uuid(), started: time.Now(),
		clients: map[string]*client{}, tickets: map[string]*ticket{}, streams: map[string]*dataStream{},
		batches: map[string]*uploadBatch{}, calls: map[string]*pendingCall{}, cfg: &config.Config{},
		undo: map[string][]*held{}, history: map[string][]focusEntry{}, lines: map[string][]claim{}, handBacks: map[string]handBack{},
		shells: map[string]string{}, envs: map[string]termEnv{}, agentTunnels: map[string]string{},
		ambientAgent: os.Getenv("SSH_AUTH_SOCK"), stopSaving: make(chan struct{}),
		pump: newPump(), lastFocus: map[string]string{}, shapes: map[string]*shape{}, portScan: newPortScanner(),
		self: self(), live: map[*live]struct{}{}, signIns: map[string]*signIn{}}
	go s.portWatcher()
	s.resumeRules.Store(resume.Builtins())
	if o.ProgramResume {
		go s.detector()
	}
	return s
}

// SetHostID keeps the host id stable across restarts.
func (s *Server) SetHostID(id string) { s.hostID = id }

// Handler serves the API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/control", s.gate(s.control))
	mux.HandleFunc("GET /api/data", s.gate(s.data))
	mux.HandleFunc("GET /api/tailnet/dial", s.tailnetDial)
	mux.HandleFunc("GET /api/help", serveHelp)
	s.authHandlers(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}` + "\n"))
	})
	return mux
}

// Close ends every connection and block.
// isClosed reports whether the server has been closed (is shutting down).
func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if s.opts.Persist && s.opts.StateDir != "" {
		if s.discard {
			if err := os.Remove(s.sessionsFile()); err != nil && !os.IsNotExist(err) {
				s.opts.Logf("discarding sessions: %v", err)
			}
		} else if err := s.writeSavedLocked(s.snapshotLocked(true)); err != nil {
			s.opts.Logf("saving sessions: %v", err)
		}
	}
	s.closed = true
	close(s.stopSaving)
	for _, c := range s.clients {
		if c.conn != nil {
			c.conn.CloseNow()
		}
	}
	for _, v := range s.sessions {
		for _, b := range v.Blocks {
			closeImpl(b)
		}
	}
	// And what was held for an undo.
	for _, list := range s.undo {
		for _, h := range list {
			h.done = true
			if h.timer != nil {
				h.timer.Stop()
			}
			switch h.kind {
			case heldBlock:
				closeImpl(h.block)
			case heldWindow:
				for _, b := range h.blocks {
					closeImpl(b)
				}
			case heldSession:
				for _, b := range h.v.Blocks {
					closeImpl(b)
				}
			}
		}
	}
	// Its terminals are gone, and their SSH agent links with them.
	if s.agentPath != "" {
		os.RemoveAll(s.agentPath)
	}
	s.pump.close()
}

// Empty reports whether no sessions are left.
func (s *Server) Empty() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions) == 0
}

type client struct {
	id, token   string
	info        object
	principal   identity.Principal
	conn        *websocket.Conn
	out         *queue
	lastOrdered string // the id of its last client.action or client.key
	seq         uint64
	attached    map[string]bool
	all         bool // event_scope "all": every session's events
	listening   bool // gets server-wide events (after bootstrap / attach_all)
	lostAt      time.Time
	connectedAt time.Time
	revision    int                       // the negotiated API revision
	done        chan struct{}             // closed when this connection ends
	actions     map[string]bool           // the client's own actions (client.keymap); nil: none declared
	actionList  []any                     // those actions as declared: name, title, category, args
	argSchemas  map[string]map[string]any // their argument schemas, where declared (client.perform checks them)
	script      *config.Script            // its own Lua (client.set_script); nil: none
	// lastActive: its last request, for choosing who performs an action.
	lastActive time.Time
}

func uuid() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	const hex = "0123456789abcdef"
	out := make([]byte, 0, 36)
	for i, x := range b {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out = append(out, '-')
		}
		out = append(out, hex[x>>4], hex[x&15])
	}
	return string(out)
}

// secret is 16 random bytes, base64url without padding: tickets and tokens.
func secret() string {
	var b [16]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func (s *Server) refuse(w http.ResponseWriter, r *http.Request) (identity.Principal, bool) {
	// Rex clients send no Origin. A browser does: refuse it, so a web page
	// can't drive the server.
	if r.Header.Get("Origin") != "" {
		http.Error(w, "browser origins are not accepted", http.StatusForbidden)
		return identity.Principal{}, false
	}
	p, err := s.opts.Identity.From(r)
	if err != nil {
		s.opts.Logf("refused %s: %v", r.RemoteAddr, err)
		http.Error(w, "forbidden", http.StatusForbidden)
		return p, false
	}
	return p, true
}

func (s *Server) control(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.refuse(w, r)
	if !ok {
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{controlProtocol}, InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	if conn.Subprotocol() != controlProtocol {
		conn.Close(websocket.StatusProtocolError, "control subprotocol rex.control.v1 is required")
		return
	}
	conn.SetReadLimit(maxMessage)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var hello struct {
		Type           string `json:"type"`
		APIRevision    *int   `json:"api_revision"`
		APIMinRevision *int   `json:"api_min_revision"`
		ReconnectToken string `json:"reconnect_token"`
		Client         object `json:"client"`
	}
	hctx, hcancel := context.WithTimeout(ctx, 8*time.Second)
	_, data, err := conn.Read(hctx)
	hcancel()
	who := "hello:" + r.RemoteAddr
	if err == nil {
		s.traceAs(who, "->", data)
	}
	if err != nil || json.Unmarshal(data, &hello) != nil || hello.Type != "hello" {
		conn.Close(websocket.StatusProtocolError, "expected hello")
		return
	}
	// The newest revision both speak; clients that name none get ours.
	rev := apiRevision
	if hello.APIRevision != nil {
		rev = min(*hello.APIRevision, apiRevision)
	}
	low := apiMinRevision
	if hello.APIMinRevision != nil {
		low = max(*hello.APIMinRevision, apiMinRevision)
	}
	if rev < low {
		msg, _ := json.Marshal(object{"type": "error", "error": object{"code": "unsupported_revision",
			"message": fmt.Sprintf("atlantis speaks API revisions %d to %d", apiMinRevision, apiRevision)}})
		s.traceAs(who, "<-", msg)
		conn.Write(ctx, websocket.MessageText, msg)
		conn.Close(websocket.StatusPolicyViolation, "unsupported API revision")
		return
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.expireClientsLocked()
	var c *client
	resumed := false
	if old := s.clients[hello.ReconnectToken]; hello.ReconnectToken != "" && old != nil && old.conn == nil &&
		old.principal.Key() == principal.Key() {
		c, resumed = old, true
	}
	if c == nil {
		c = &client{id: "client:" + uuid(), token: secret(), attached: map[string]bool{}, principal: principal}
		s.clients[c.token] = c
	}
	c.info = clientInfo(hello.Client)
	c.conn = conn
	c.connectedAt = time.Now()
	c.revision = rev
	c.lastActive = time.Now()
	done := make(chan struct{})
	c.done = done
	c.out = newQueue()
	out := c.out
	cw := object{"id": c.id, "reconnect_token": c.token}
	if resumed {
		cw["resumed"] = true
	}
	// A resumed client hasn't left: as on Rex, only the sessions it is
	// attached to hear (client_connection_changed, reconnectedLocked).
	if !resumed {
		s.clientEventLocked("client_joined", object{"client": s.clientEntryLocked(c)})
	}
	welcome := object{"type": "welcome", "protocol": controlProtocol,
		"api_revision": rev, "api_server_revision": apiRevision, "api_min_revision": apiMinRevision,
		"server": object{"name": "atlantis", "version": Version, "host_id": s.hostID, "instance_id": s.instanceID},
		"limits": object{"max_message_bytes": maxMessage}, "client": cw}
	s.mu.Unlock()
	if !out.push(welcome) {
		return
	}
	if resumed { // after the welcome: it may send events
		s.mu.Lock()
		if c.conn == conn {
			s.reconnectedLocked(c)
		}
		s.mu.Unlock()
	}
	s.opts.Logf("control: %s connected (%s)%s", c.id, principal.Kind, map[bool]string{true: ", resumed"}[resumed])

	// A command line's connection is its whole life; another client may
	// come back with its token (even after closing cleanly: it may be
	// reconnecting).
	defer func() {
		s.mu.Lock()
		if c.conn == conn {
			c.conn = nil
			c.lostAt = time.Now()
			cli := c.info["kind"] == "cli"
			s.connectionLostLocked(c, cli)
			if cli {
				delete(s.clients, c.token)
				c.dropScript()
				s.clientGoneLocked(c)
				s.clientEventLocked("client_left", object{"client_id": c.id})
			}
		}
		s.mu.Unlock()
		out.close()
		close(done)
		s.opts.Logf("control: %s disconnected", c.id)
	}()
	// client.action runs here, in order, apart from other requests.
	lane := make(chan func(), 64)
	go func() {
		for {
			select {
			case run := <-lane:
				run()
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		defer cancel()
		for {
			msg, ok := out.next(ctx)
			if !ok {
				return
			}
			s.trace(c, "<-", msg)
			if err := conn.Write(ctx, websocket.MessageText, msg); err != nil {
				return
			}
		}
	}()
	for {
		kind, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		if kind != websocket.MessageText {
			continue
		}
		s.trace(c, "->", data)
		var req struct {
			Type    string          `json:"type"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(data, &req) != nil || req.Type != "request" || req.Method == "" {
			conn.Close(websocket.StatusProtocolError, "invalid request")
			return
		}
		var id string
		if json.Unmarshal(req.ID, &id) != nil || id == "" {
			conn.Close(websocket.StatusProtocolError, "a request needs a string id")
			return
		}
		args := object{}
		if len(req.Payload) > 0 && string(req.Payload) != "null" {
			if json.Unmarshal(req.Payload, &args) != nil || args == nil {
				conn.Close(websocket.StatusProtocolError, "payload must be an object")
				return
			}
		}
		// client.action and client.key are ordered: an action's reply says
		// which of them came before it (ordered_after), refused or not.
		orderedAfter := ""
		if req.Method == "client.action" || req.Method == "client.key" {
			s.mu.Lock()
			orderedAfter, c.lastOrdered = c.lastOrdered, id
			s.mu.Unlock()
		}
		// Refused before anything runs, as Rex refuses it (validate.go).
		err = checkRevision(req.Method, c.revision)
		if err == nil {
			err = validateRequest(req.Method, args)
		}
		if err != nil {
			s.mu.Lock()
			if !s.closed && c.conn == conn {
				s.respondLocked(c, conn, id, req.Method, c.seq, nil, err)
			}
			s.mu.Unlock()
			continue
		}
		if asyncMethods[req.Method] {
			s.serveAsync(ctx, c, conn, lane, id, req.Method, args, orderedAfter)
			continue
		}
		if s.scriptMethod(ctx, c, conn, id, req.Method, args) {
			continue
		}
		s.serve(c, conn, id, req.Method, args)
	}
}

// serve handles one request and queues its response.
func (s *Server) serve(c *client, conn *websocket.Conn, id, method string, args object) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || c.conn != conn {
		return
	}
	// seq: the last event queued before the request; a snapshot in the reply
	// includes everything up to it.
	seq := c.seq
	c.lastActive = time.Now()
	result, err := s.dispatch(c, method, args)
	// Focus history: where the session's focus is after the call.
	if err == nil && (strings.HasPrefix(method, "session.") || method == "block.close") {
		if v := s.session(str(args, "session_id")); v != nil && c.attached[v.ID] {
			s.recordFocusLocked(c, v)
		}
	}
	s.respondLocked(c, conn, id, method, seq, result, err)
}

func (s *Server) respondLocked(c *client, conn *websocket.Conn, id, method string, seq uint64, result any, err error) {
	resp := object{"type": "response", "id": id, "seq": seq}
	if err != nil {
		code, msg := errorCode(err)
		resp["error"] = object{"code": code, "message": msg, "status": errorStatus(code)}
		s.opts.Logf("%s %s: %s: %s", c.id, method, code, msg)
	} else {
		if result == nil {
			result = object{}
		}
		resp["payload"] = result
	}
	if !c.out.push(resp) {
		conn.CloseNow()
	}
}

func clientInfo(in object) object {
	out := object{}
	for _, k := range []string{"name", "version", "platform", "kind", "label"} {
		if v, ok := in[k].(string); ok && v != "" && len(v) <= 256 {
			out[k] = v
		}
	}
	return out
}

func (s *Server) expireClientsLocked() {
	for token, c := range s.clients {
		if c.conn == nil && time.Since(c.lostAt) > resumeWindow {
			delete(s.clients, token)
			c.dropScript()
			s.clientGoneLocked(c)
			// Gone for good: nothing of its can be undone now.
			s.freeHoldsLocked(func(h *held) bool { return h.client == c.id })
			for _, v := range s.sessions {
				if c.attached[v.ID] {
					s.clientDisconnectedLocked(c, v.ID)
				}
			}
			s.clientEventLocked("client_left", object{"client_id": c.id})
		}
	}
}

// emitLocked queues a server-wide event to listening clients.
func (s *Server) emitLocked(kind string, payload object) {
	for _, c := range s.clients {
		if c.conn != nil && c.listening {
			s.sendLocked(c, kind, payload)
		}
	}
}

// sessionEventLocked queues a session's event to clients attached to it (or
// listening to all).
func (s *Server) sessionEventLocked(sessionID, kind string, payload object) {
	wrapped := object{"session_id": sessionID, "event": object{"type": kind, "payload": payload}}
	for _, c := range s.clients {
		if c.conn != nil && (c.attached[sessionID] || c.all && c.listening) {
			s.sendLocked(c, "session_event", wrapped)
		}
	}
}

func (s *Server) sendLocked(c *client, kind string, payload object) {
	c.seq++
	data, err := json.Marshal(object{"type": "event", "seq": c.seq, "payload": object{"type": kind, "payload": payload}})
	if err != nil {
		s.opts.Logf("%s: event %s: %v", c.id, kind, err)
		return
	}
	if len(data) > maxMessage {
		// Too large to send (API revision 18): event_dropped in its place,
		// with its seq, and the connection stays open. A client from before
		// the revision gets nothing in its place.
		if c.revision < droppedRevision {
			return
		}
		data, _ = json.Marshal(object{"type": "event", "seq": c.seq,
			"payload": object{"type": "event_dropped", "payload": droppedEvent(kind, payload)}})
	}
	if !c.out.pushBytes(data) {
		c.conn.CloseNow()
	}
}

// droppedRevision: event_dropped, for an event too large to send.
const droppedRevision = 18

// droppedEvent is event_dropped's payload for an event: its type (inside a
// session_event, the type there), the session and, for a block_event, the
// block, its creator and the event's name; and its size, the event without
// the control message around it.
func droppedEvent(kind string, payload object) object {
	event, _ := json.Marshal(object{"type": kind, "payload": payload})
	out := object{"event_type": kind, "size": len(event)}
	if kind != "session_event" {
		return out
	}
	out["session_id"] = payload["session_id"]
	inner, _ := payload["event"].(object)
	out["event_type"] = inner["type"]
	if inner["type"] == "block_event" {
		if b, ok := inner["payload"].(object); ok {
			out["block_id"], out["creator_name"], out["block_event_name"] = b["block_id"], b["creator_name"], b["name"]
		}
	}
	return out
}

// status is server.status, and session.bootstrap's server_status. Since API
// revision 2 it carries the revisions too: Rex's app reads them from a
// bootstrap, and takes a server without them for revision 0.
func (s *Server) status() object {
	return object{"api_revision": apiRevision, "api_min_revision": apiMinRevision,
		"pid": os.Getpid(), "instance_id": s.instanceID, "host_id": s.hostID, "started_at": s.started,
		"session_count": len(s.sessions), "server": "atlantis", "version": Version, "exit_empty": false,
		"config": s.configInfoLocked(), "tailscale": s.tailscaleStatus(), "listeners": s.listenersView()}
}

func (s *Server) listenersView() []any {
	if s.listeners == nil {
		return []any{}
	}
	return s.listeners()
}

func (s *Server) version() object {
	return object{"rex_version": "atlantis-" + Version, "api_revision": apiRevision, "api_min_revision": apiMinRevision,
		"platform": runtime.GOOS + "_" + runtime.GOARCH, "dirty": false}
}

// Errors carry Rex codes.
type apiError struct{ code, msg string }

func (e *apiError) Error() string { return e.msg }

func bad(msg string) error     { return &apiError{"bad_request", msg} }
func missing(msg string) error { return &apiError{"not_found", msg} }

func errorCode(err error) (string, string) {
	var ae *apiError
	var me *model.Error
	switch {
	case errors.As(err, &ae):
		return ae.code, ae.msg
	case errors.As(err, &me):
		return me.Code, me.Message
	}
	return termErrorCode(err)
}

// errorStatus: the HTTP status Rex sends with an error's code. Measured on
// Rex 1.0.2: bad_request and revision_too_low 400, not_found,
// method_not_found and session_not_found 404, conflict 409, timeout 504
// (and not_supported 400, on the tailnet dial route). The rest are the
// usual statuses for what they mean.
func errorStatus(code string) int {
	switch code {
	case "bad_request", "revision_too_low", "not_supported":
		return 400
	case "unauthorized":
		return 401
	case "forbidden", "refused":
		return 403
	case "not_found", "method_not_found", "session_not_found":
		return 404
	case "conflict":
		return 409
	case "too_large":
		return 413
	case "resource_exhausted":
		return 429
	case "client_unavailable":
		return 503
	case "timeout":
		return 504
	}
	return 500
}

// connectedLocked: a client with this id has a connection now.
func (s *Server) connectedLocked(id string) bool {
	for _, c := range s.clients {
		if c.id == id {
			return c.conn != nil
		}
	}
	return false
}
