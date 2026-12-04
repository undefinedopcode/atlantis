package server

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"

	"github.com/undefinedopcode/atlantis/pkg/model"
)

// The tunnel block (Rex's API revisions 14, 28 and 29), as Rex 1.0.2 has it
// (measured against a Rex server): rex forward's ssh -L and -R.
//
//   - dial (-L): for each stream its owner opens (data.connect with a
//     data_ref_id of its own choosing, conventionally conn:<base32>, over
//     rex.data.bytes.v1), the server connects to host:port or a Unix socket
//     and relays.
//   - listen (-R): the server listens on an address or a Unix socket; each
//     connection it accepts is announced to the owner (block_event
//     connection_requested {ref, peer, client}), which opens the ref's
//     stream and connects it onward. A connection nobody claims within 30s,
//     or one that arrives while the tunnel has no owner, is reset.
//   - ssh_agent (listen): the tunnel is the session's terminals' SSH agent
//     (agent.go).
//
// A stream carries the bytes as binary messages; an empty one is the end of
// that side's bytes (a half-close). Once both sides have ended, the stream
// closes 1000. A failed dial, a broken connection, a claim that isn't the
// caller's, and the owner changing close it 1001 "data provider canceled";
// the block closing closes it 4000 "block closed". Tunnels are kept across
// a restart (a listen on port 0 gets a new port), with no owner.

const (
	tunnelCreator = "com.superlogical.tunnel"
	tunnelDial    = tunnelCreator + ".dial"
	tunnelListen  = tunnelCreator + ".listen"

	tunnelDialWait = 10 * time.Second
	tunnelMaxLabel = 255

	statusTunnelGone   websocket.StatusCode = 4000
	reasonTunnelGone                        = "block closed"
	reasonTunnelCancel                      = "data provider canceled"
)

// tunnelSockets: the Unix sockets tunnels listen on, so one that's in use
// is known without connecting to it (which a tunnel would announce).
var tunnelSockets sync.Map

// tunnelClaimWait: how long an accepted connection waits for its stream.
var tunnelClaimWait = 30 * time.Second

//go:embed tunnel_creator.json
var tunnelCreatorJSON []byte

type tunnelBlock struct {
	s       *Server
	blockID string
	flavor  string         // dial or listen
	options map[string]any // as given, to save

	// dial: where each stream goes.
	network, addr string
	// listen
	ln       net.Listener
	sockPath string // a Unix socket made, removed at close
	sshAgent bool
	// What info reports.
	target, address, requestedPath, clientAddress, clientTarget string

	mu        sync.Mutex
	closed    bool
	owner     string
	lastOwner string
	pending   map[string]*tunnelPending
	active    map[*tunnelRelay]bool
}

// tunnelPending: a connection a listen tunnel accepted, waiting for its
// stream.
type tunnelPending struct {
	conn   net.Conn
	client string
	timer  *time.Timer
}

// tunnelRelay: a stream relaying a connection.
type tunnelRelay struct {
	ref  string
	ws   *websocket.Conn
	conn net.Conn
	once sync.Once
}

func (r *tunnelRelay) end(code websocket.StatusCode, reason string) {
	r.once.Do(func() {
		if r.conn != nil {
			r.conn.Close()
		}
		r.ws.Close(code, reason)
	})
}

func tunnelOf(b *model.Block) *tunnelBlock {
	t, _ := b.Impl.(*tunnelBlock)
	return t
}

// tunnelError: Rex's words, with the flavor it was creating.
func tunnelError(flavor, code, msg string) error {
	return &apiError{code, fmt.Sprintf("creating %q: %s", flavor, msg)}
}

// tunnelOptions reads options as Rex decodes them (a Go struct, unknown
// fields refused, ports uint16).
type tunnelOptions struct {
	host, address, path, clientAddress, clientTarget string
	port                                             int
	hasPort, sshAgent                                bool
}

func readTunnelOptions(flavor string, o map[string]any) (tunnelOptions, error) {
	var out tunnelOptions
	structName, fields := "DialOptions", map[string]string{"host": "string", "port": "uint16", "path": "string", "client_address": "string"}
	if flavor == tunnelListen {
		structName, fields = "ListenOptions", map[string]string{"address": "string", "port": "uint16", "path": "string",
			"ssh_agent": "bool", "client_target": "string"}
	}
	decodeErr := func(msg string) error {
		return tunnelError(flavor, "bad_request", "decoding flavor options: json: "+msg)
	}
	for k, v := range o {
		kind, ok := fields[k]
		if !ok {
			return out, decodeErr(fmt.Sprintf("unknown field %q", k))
		}
		if v == nil {
			continue
		}
		mismatch := func(what string) error {
			return decodeErr(fmt.Sprintf("cannot unmarshal %s into Go struct field %s.%s of type %s", what, structName, k, kind))
		}
		switch kind {
		case "string":
			str, ok := v.(string)
			if !ok {
				return out, mismatch(jsonKindName(v))
			}
			switch k {
			case "host":
				out.host = str
			case "address":
				out.address = str
			case "path":
				out.path = str
			case "client_address":
				out.clientAddress = str
			case "client_target":
				out.clientTarget = str
			}
		case "bool":
			b, ok := v.(bool)
			if !ok {
				return out, mismatch(jsonKindName(v))
			}
			out.sshAgent = b
		case "uint16":
			n, ok := v.(float64)
			if !ok {
				return out, mismatch(jsonKindName(v))
			}
			if n != float64(int(n)) || n < 0 || n > 65535 {
				return out, mismatch("number " + strconv.FormatFloat(n, 'f', -1, 64))
			}
			out.port, out.hasPort = int(n), true
		}
	}
	return out, nil
}

// jsonKindName: as encoding/json names a value it can't decode.
func jsonKindName(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "bool"
	case []any:
		return "array"
	}
	return "object"
}

// resolveSocketPath: an absolute path, or one under the home directory
// (~/), as Rex takes them.
func resolveSocketPath(flavor, p string) (string, error) {
	if runtime.GOOS == "windows" {
		return "", tunnelError(flavor, "bad_request", "Unix sockets are not supported on Windows")
	}
	if strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", tunnelError(flavor, "internal", err.Error())
		}
		return filepath.Join(home, p[2:]), nil
	}
	if !filepath.IsAbs(p) {
		return "", tunnelError(flavor, "bad_request", fmt.Sprintf("path: %q is not an absolute path and does not start with ~/", p))
	}
	return filepath.Clean(p), nil
}

// newTunnelBlock is the factory's tunnel block (id, a restored one's);
// sessionID is its session (an SSH agent tunnel's).
func (s *Server) newTunnelBlock(sessionID, id string, spec model.BlockSpec) (*model.Block, error) {
	o := spec.Options
	if o == nil {
		o = map[string]any{}
	}
	opts, err := readTunnelOptions(spec.Flavor, o)
	if err != nil {
		return nil, err
	}
	b := &model.Block{ID: id, Label: spec.Label, Flavor: spec.Flavor, Creator: tunnelCreator}
	t := &tunnelBlock{s: s, blockID: b.ID, options: o, pending: map[string]*tunnelPending{}, active: map[*tunnelRelay]bool{}}
	if spec.Flavor == tunnelDial {
		t.flavor = "dial"
		err = t.setUpDial(opts)
	} else {
		t.flavor = "listen"
		err = t.setUpListen(sessionID, opts)
	}
	if err != nil {
		return nil, err
	}
	if b.Label == "" {
		b.Label = t.flavor
	}
	b.Impl = t
	return b, nil
}

func (t *tunnelBlock) setUpDial(o tunnelOptions) error {
	const flavor = tunnelDial
	if len(o.clientAddress) > tunnelMaxLabel {
		return tunnelError(flavor, "bad_request", fmt.Sprintf("client_address is %d bytes, longer than %d", len(o.clientAddress), tunnelMaxLabel))
	}
	t.clientAddress = o.clientAddress
	if o.path != "" {
		if o.host != "" || o.port != 0 {
			return tunnelError(flavor, "bad_request", "give either path or host and port, not both")
		}
		p, err := resolveSocketPath(flavor, o.path)
		if err != nil {
			return err
		}
		t.network, t.addr, t.target, t.requestedPath = "unix", p, p, o.path
		return nil
	}
	if o.host == "" {
		return tunnelError(flavor, "bad_request", "streamrelay: dialer needs a host or a path")
	}
	if o.port == 0 {
		return tunnelError(flavor, "bad_request", "streamrelay: dialer needs a port")
	}
	t.network, t.addr = "tcp", net.JoinHostPort(o.host, strconv.Itoa(o.port))
	t.target = t.addr
	return nil
}

func (t *tunnelBlock) setUpListen(sessionID string, o tunnelOptions) error {
	const flavor = tunnelListen
	if len(o.clientTarget) > tunnelMaxLabel {
		return tunnelError(flavor, "bad_request", fmt.Sprintf("client_target is %d bytes, longer than %d", len(o.clientTarget), tunnelMaxLabel))
	}
	t.clientTarget = o.clientTarget
	switch {
	case o.sshAgent:
		if o.address != "" || o.port != 0 || o.path != "" {
			return tunnelError(flavor, "bad_request", "an ssh_agent tunnel takes no address, port or path")
		}
		if runtime.GOOS == "windows" {
			return tunnelError(flavor, "bad_request", "Unix sockets are not supported on Windows")
		}
		p, err := t.s.agentTunnelPath(sessionID)
		if err != nil {
			return tunnelError(flavor, "internal", err.Error())
		}
		if err := t.listenUnix(p); err != nil {
			return err
		}
		t.sshAgent = true
		t.s.agentTunnelUp(sessionID, p)
	case o.path != "":
		if o.address != "" || o.port != 0 {
			return tunnelError(flavor, "bad_request", "give either path or address and port, not both")
		}
		p, err := resolveSocketPath(flavor, o.path)
		if err != nil {
			return err
		}
		if err := t.listenUnix(p); err != nil {
			return err
		}
		t.requestedPath = o.path
	default:
		addr := o.address
		if addr == "" {
			addr = "127.0.0.1"
		}
		ip, err := netip.ParseAddr(addr)
		if err != nil {
			return tunnelError(flavor, "bad_request", "listen address: "+err.Error())
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(o.port)))
		if err != nil {
			return tunnelError(flavor, listenErrorCode(err), "streamrelay: "+err.Error())
		}
		t.ln, t.address = ln, ln.Addr().String()
	}
	go t.accept()
	return nil
}

func listenErrorCode(err error) string {
	if errors.Is(err, syscall.EADDRINUSE) {
		return "conflict"
	}
	return "bad_request"
}

// listenUnix: a socket only its owner can connect to, in directories made
// 0700; a stale socket (nothing listening) is replaced, a live one or any
// other file refused.
func (t *tunnelBlock) listenUnix(p string) error {
	const flavor = tunnelListen
	inUse := tunnelError(flavor, "conflict", fmt.Sprintf("streamrelay: listen unix %s: bind: address already in use", p))
	if _, ours := tunnelSockets.Load(p); ours {
		return inUse
	}
	if fi, err := os.Lstat(p); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return tunnelError(flavor, "bad_request", "streamrelay: the path exists and is not a socket: "+p)
		}
		if c, err := net.DialTimeout("unix", p, time.Second); err == nil {
			c.Close()
			return inUse
		}
		os.Remove(p)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return tunnelError(flavor, "bad_request", "streamrelay: "+err.Error())
	}
	ln, err := net.Listen("unix", p)
	if err != nil {
		return tunnelError(flavor, listenErrorCode(err), "streamrelay: "+err.Error())
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false) // removed below, if still ours
	os.Chmod(p, 0o600)
	tunnelSockets.Store(p, true)
	t.ln, t.sockPath, t.address = ln, p, p
	return nil
}

// newConnRef: conn: and 26 base32 letters, as Rex's.
func newConnRef() string {
	b := make([]byte, 16)
	rand.Read(b)
	return "conn:" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
}

// reset ends a connection abruptly (a TCP reset, where it is one).
func reset(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetLinger(0)
	}
	c.Close()
}

func (t *tunnelBlock) accept() {
	for {
		c, err := t.ln.Accept()
		if err != nil {
			if t.isClosed() {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		t.mu.Lock()
		owner := t.owner
		if t.closed || owner == "" {
			t.mu.Unlock()
			reset(c)
			continue
		}
		ref := newConnRef()
		p := &tunnelPending{conn: c, client: owner}
		p.timer = time.AfterFunc(tunnelClaimWait, func() {
			t.mu.Lock()
			if t.pending[ref] == p {
				delete(t.pending, ref)
				reset(c)
			}
			t.mu.Unlock()
		})
		t.pending[ref] = p
		t.mu.Unlock()
		peer := ""
		if _, ok := c.RemoteAddr().(*net.TCPAddr); ok {
			peer = c.RemoteAddr().String()
		}
		t.s.tunnelEvent(t.blockID, "connection_requested", object{"ref": ref, "peer": peer, "client": owner})
	}
}

func (t *tunnelBlock) isClosed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

// tunnelEvent: a block_event of the tunnel's, to its session.
func (s *Server) tunnelEvent(blockID, name string, payload object) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v := s.sessionOf(blockID); v != nil {
		s.sessionEventLocked(v.ID, "block_event", object{"block_id": blockID, "creator_name": tunnelCreator,
			"name": name, "payload": payload})
	}
}

// setOwner: the owner changed. What the last one had open ends.
func (t *tunnelBlock) setOwner(owner string) {
	t.mu.Lock()
	if owner == t.owner {
		t.mu.Unlock()
		return
	}
	t.owner = owner
	if owner != "" {
		t.lastOwner = owner
	}
	relays, pending := t.takeAllLocked()
	t.mu.Unlock()
	for _, p := range pending {
		reset(p.conn)
	}
	// Not waiting on the close handshakes: this runs under the server's
	// lock.
	for _, r := range relays {
		go r.end(websocket.StatusGoingAway, reasonTunnelCancel)
	}
}

func (t *tunnelBlock) takeAllLocked() ([]*tunnelRelay, []*tunnelPending) {
	var relays []*tunnelRelay
	for r := range t.active {
		relays = append(relays, r)
	}
	var pending []*tunnelPending
	for ref, p := range t.pending {
		p.timer.Stop()
		pending = append(pending, p)
		delete(t.pending, ref)
	}
	return relays, pending
}

// close: the block is gone.
func (t *tunnelBlock) close() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	relays, pending := t.takeAllLocked()
	t.mu.Unlock()
	if t.ln != nil {
		t.ln.Close()
	}
	if t.sockPath != "" {
		os.Remove(t.sockPath)
		tunnelSockets.Delete(t.sockPath)
	}
	if t.sshAgent {
		t.s.agentTunnelDown(t.sockPath)
	}
	for _, p := range pending {
		reset(p.conn)
	}
	for _, r := range relays {
		go r.end(statusTunnelGone, reasonTunnelGone)
	}
}

// info is the block's one method.
func (t *tunnelBlock) info() object {
	t.mu.Lock()
	defer t.mu.Unlock()
	o := object{"flavor": t.flavor, "connections": len(t.active)}
	if t.flavor == "dial" {
		o["target"] = t.target
		if t.clientAddress != "" {
			o["client_address"] = t.clientAddress
		}
	} else {
		o["address"] = t.address
		if t.clientTarget != "" {
			o["client_target"] = t.clientTarget
		}
	}
	if t.requestedPath != "" {
		o["requested_path"] = t.requestedPath
	}
	if t.sshAgent {
		o["ssh_agent"] = true
	}
	if t.lastOwner != "" {
		o["last_owner"] = t.lastOwner
	}
	return o
}

func (s *Server) tunnelMethod(t *tunnelBlock, name string) (any, error) {
	if name == "info" {
		return t.info(), nil
	}
	return nil, &apiError{"method_not_found", "method not implemented: " + tunnelCreator + "." + name}
}

// tunnelCreatorEntry is the block's entry in block_creator.list: Rex's.
func (s *Server) tunnelCreatorEntry() object {
	var o object
	json.Unmarshal(tunnelCreatorJSON, &o)
	o["host_id"] = s.hostID
	return o
}

// serveTunnel relays one stream: ref's connection (listen), or a new one to
// the target (dial). client is the stream's ticket's.
func (s *Server) serveTunnel(ctx context.Context, ws *websocket.Conn, t *tunnelBlock, ref, client string) {
	ws.SetReadLimit(chunkSize + 1024)
	r := &tunnelRelay{ref: ref, ws: ws}
	t.mu.Lock()
	ok := !t.closed && client == t.owner
	if t.flavor == "listen" {
		p := t.pending[ref]
		if p == nil || p.client != client {
			ok = false
		} else if ok {
			p.timer.Stop()
			delete(t.pending, ref)
			r.conn = p.conn
		}
	}
	for other := range t.active {
		if other.ref == ref {
			ok = false
		}
	}
	if ok {
		t.active[r] = true
	}
	t.mu.Unlock()
	if !ok {
		ws.Close(websocket.StatusGoingAway, reasonTunnelCancel)
		return
	}
	defer func() {
		t.mu.Lock()
		delete(t.active, r)
		t.mu.Unlock()
	}()
	if r.conn == nil {
		d := net.Dialer{Timeout: tunnelDialWait}
		c, err := d.DialContext(ctx, t.network, t.addr)
		if err != nil {
			r.end(websocket.StatusGoingAway, reasonTunnelCancel)
			return
		}
		t.mu.Lock()
		gone := !t.active[r]
		r.conn = c
		t.mu.Unlock()
		if gone { // closed or passed on while dialling
			c.Close()
			return
		}
	}
	s.relay(ctx, r)
}

// relay copies both ways; an empty message is the end of a side.
func (s *Server) relay(ctx context.Context, r *tunnelRelay) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	in, out := make(chan bool, 1), make(chan bool, 1)
	go func() { // stream → connection
		for {
			kind, msg, err := r.ws.Read(ctx)
			if err != nil {
				in <- false
				return
			}
			if kind != websocket.MessageBinary {
				continue
			}
			if len(msg) == 0 {
				closeWrite(r.conn)
				in <- true
				return
			}
			if _, err := r.conn.Write(msg); err != nil {
				in <- false
				return
			}
		}
	}()
	go func() { // connection → stream
		buf := make([]byte, chunkSize)
		for {
			n, err := r.conn.Read(buf)
			if n > 0 {
				if werr := r.ws.Write(ctx, websocket.MessageBinary, buf[:n]); werr != nil {
					out <- false
					return
				}
			}
			if errors.Is(err, io.EOF) {
				out <- r.ws.Write(ctx, websocket.MessageBinary, []byte{}) == nil
				return
			}
			if err != nil {
				out <- false
				return
			}
		}
	}()
	for done := 0; done < 2; done++ {
		var ok bool
		select {
		case ok = <-in:
		case ok = <-out:
		}
		if !ok {
			r.end(websocket.StatusGoingAway, reasonTunnelCancel)
			return
		}
	}
	r.end(websocket.StatusNormalClosure, "")
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}

// tunnelTicketLocked is data.connect for a tunnel: a ticket for one
// connection's stream, rex.data.bytes.v1. As on Rex, the ticket is given
// out whatever the ref; whether it's the caller's to open is settled when
// the stream opens.
func (s *Server) tunnelTicketLocked(c *client, v *model.Session, b *model.Block, a object) (any, error) {
	if sub := str(a, "subprotocol"); sub != "" && sub != bytesProtocol {
		return nil, bad("unsupported data subprotocol")
	}
	ref := str(a, "data_ref_id")
	if ref == "" {
		return nil, bad("data_ref_id is required")
	}
	s.sweepLocked()
	if len(s.tickets) >= maxTickets {
		return nil, &apiError{"resource_exhausted", "too many pending data connections"}
	}
	tok := secret()
	s.tickets[tok] = &ticket{session: v.ID, block: b.ID, principal: c.principal, expires: time.Now().Add(ticketLife),
		kind: "tunnel", tunnel: tunnelOf(b), tunnelRef: ref, tunnelClient: c.id}
	return object{"ticket": tok, "expires_in_ms": ticketLife.Milliseconds()}, nil
}

// tunnelSaved: what a tunnel needs to come back after a restart.
func tunnelSaved(t *tunnelBlock) map[string]any {
	return map[string]any{"tunnel": t.options}
}

// restoreTunnel brings a saved tunnel back, with no owner (a listen on
// port 0 gets a new port).
func (s *Server) restoreTunnel(sessionID string, b *model.Block, extra map[string]any) error {
	o, _ := extra["tunnel"].(map[string]any)
	nb, err := s.newTunnelBlock(sessionID, b.ID, model.BlockSpec{Flavor: b.Flavor, Label: b.Label, Options: o})
	if err != nil {
		return err
	}
	b.Impl, b.Owner = nb.Impl, ""
	return nil
}
