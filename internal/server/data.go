package server

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"time"

	"github.com/coder/websocket"

	"github.com/undefinedopcode/atlantis/internal/identity"
	"github.com/undefinedopcode/atlantis/pkg/model"
	"github.com/undefinedopcode/atlantis/pkg/term"
)

const (
	ticketLife = time.Minute
	maxTickets = 1024
	maxStreams = 1024

	// Close code 4000: the block is gone; reconnecting can't help.
	statusBlockGone websocket.StatusCode = 4000
)

// Rejection reasons in 0x82 <reason>.
const (
	rejectUnknown   = 1 // no such ticket or token, or not this caller's
	rejectSnapshot  = 2
	rejectMalformed = 7
)

// ticket opens one terminal stream, once, for the principal it was issued to.
type ticket struct {
	session, block string
	principal      identity.Principal
	expires        time.Time
	// A byte stream's ticket ("upload" or "download"); terminal otherwise.
	kind     string
	upload   *uploadFile
	download string
	// An fs block's transfer (fs.go).
	fsUp   *fsUpload
	fsDown *fsDownload
	// A tunnel's connection (tunnel.go): its ref, and the client the
	// ticket was issued to.
	tunnel       *tunnelBlock
	tunnelRef    string
	tunnelClient string
}

// fsBlock: the fs block a ticket holds a waiting place in, if any.
func (t *ticket) fsBlock() *fsBlock {
	switch {
	case t.fsUp != nil:
		return t.fsUp.block
	case t.fsDown != nil:
		return t.fsDown.block
	}
	return nil
}

// dataStream is an open (or recently lost) terminal stream, resumable by its
// token.
type dataStream struct {
	stream    *term.Stream
	principal identity.Principal
	conn      *websocket.Conn
	lostAt    time.Time
}

func (s *Server) issueTicketLocked(c *client, v *model.Session, a object) (any, error) {
	if b := v.Blocks[str(a, "block_id")]; b != nil && tunnelOf(b) != nil {
		return s.tunnelTicketLocked(c, v, b, a)
	}
	if b := v.Blocks[str(a, "block_id")]; b != nil && onboardingOf(b) != nil {
		// No stream, in Rex's words.
		if str(a, "data_ref_id") == "" {
			return nil, bad("invalid data reference: reference is empty")
		}
		return nil, missing("block data provider not found: " + b.ID)
	}
	if ref := str(a, "data_ref_id"); ref != "" && ref != "terminal" {
		return nil, missing("data reference not found")
	}
	if sub := str(a, "subprotocol"); sub != "" && sub != terminalProtocol {
		return nil, bad("unsupported data subprotocol")
	}
	b := v.Blocks[str(a, "block_id")]
	if b == nil {
		return nil, missing("block not found")
	}
	if termOf(b) == nil {
		return nil, missing("data reference not found")
	}
	s.sweepLocked()
	if len(s.tickets) >= maxTickets || len(s.streams) >= maxStreams {
		return nil, &apiError{"resource_exhausted", "too many pending data connections"}
	}
	t := s.newTicketLocked(c, v, b)
	return object{"ticket": t["ticket"], "expires_in_ms": t["expires_in_ms"], "subprotocol": terminalProtocol}, nil
}

func (s *Server) newTicketLocked(c *client, v *model.Session, b *model.Block) object {
	tok := secret()
	s.tickets[tok] = &ticket{session: v.ID, block: b.ID, principal: c.principal, expires: time.Now().Add(ticketLife)}
	return object{"block_id": b.ID, "data_ref_id": "terminal", "ticket": tok, "subprotocol": terminalProtocol,
		"expires_in_ms": ticketLife.Milliseconds()}
}

// sweepLocked forgets expired tickets and streams lost too long ago.
func (s *Server) sweepLocked() {
	now := time.Now()
	for tok, t := range s.tickets {
		if now.After(t.expires) {
			if t.upload != nil {
				go t.upload.batch.fail(errors.New("the upload never connected"))
			}
			if f := t.fsBlock(); f != nil {
				f.release()
			}
			delete(s.tickets, tok)
		}
	}
	for tok, d := range s.streams {
		if d.conn == nil && now.Sub(d.lostAt) > resumeWindow {
			d.stream.Close()
			delete(s.streams, tok)
		}
		select {
		case <-d.stream.Done():
			if d.conn == nil {
				delete(s.streams, tok)
			}
		default:
		}
	}
}

func (s *Server) data(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.refuse(w, r)
	if !ok {
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{terminalProtocol, bytesProtocol}, InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(4096)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	reject := func(reason byte) {
		conn.Write(ctx, websocket.MessageBinary, []byte{0x82, reason})
		conn.Close(websocket.StatusPolicyViolation, "data handshake rejected")
	}
	proto := conn.Subprotocol()
	if proto != terminalProtocol && proto != bytesProtocol {
		reject(rejectMalformed)
		return
	}
	hctx, hcancel := context.WithTimeout(ctx, 8*time.Second)
	kind, hello, err := conn.Read(hctx)
	hcancel()
	if err != nil {
		return
	}
	if kind != websocket.MessageBinary || len(hello) == 0 {
		reject(rejectMalformed)
		return
	}

	var d *dataStream
	var token string
	var offset uint64
	reason := byte(rejectUnknown)
	s.mu.Lock()
	switch {
	case hello[0] == 0x01 && len(hello) == 17:
		key := base64.RawURLEncoding.EncodeToString(hello[1:])
		t := s.tickets[key]
		delete(s.tickets, key) // a ticket works once, even if this fails
		if t != nil {
			if f := t.fsBlock(); f != nil {
				f.release() // no longer waiting
			}
		}
		if t == nil || time.Now().After(t.expires) || t.principal.Key() != principal.Key() {
			break
		}
		v := s.session(t.session)
		if v == nil || v.Blocks[t.block] == nil {
			break
		}
		if (t.kind != "") != (proto == bytesProtocol) {
			reason = rejectMalformed
			break
		}
		if t.kind != "" {
			s.mu.Unlock()
			if conn.Write(ctx, websocket.MessageBinary, bytesWelcome()) != nil {
				if t.upload != nil {
					t.upload.batch.fail(errors.New("the upload's connection failed"))
				}
				return
			}
			switch {
			case t.tunnel != nil:
				s.serveTunnel(ctx, conn, t.tunnel, t.tunnelRef, t.tunnelClient)
			case t.fsUp != nil:
				s.serveFSUpload(ctx, conn, t.fsUp)
			case t.fsDown != nil:
				s.serveFSDownload(ctx, conn, t.fsDown)
			case t.upload != nil:
				s.serveUpload(ctx, conn, t.upload)
			default:
				s.serveDownload(ctx, conn, t.download)
			}
			return
		}
		tm := termOf(v.Blocks[t.block])
		st, err := tm.OpenStream()
		if err != nil {
			reason = rejectSnapshot
			s.opts.Logf("data: snapshot of %s: %v", t.block, err)
			break
		}
		token = secret()
		d = &dataStream{stream: st, principal: principal}
		s.streams[token] = d
	case hello[0] == 0x02 && len(hello) == 25 && proto == terminalProtocol:
		token = base64.RawURLEncoding.EncodeToString(hello[1:17])
		offset = binary.LittleEndian.Uint64(hello[17:])
		if old := s.streams[token]; old != nil && old.conn == nil && time.Since(old.lostAt) <= resumeWindow &&
			old.principal.Key() == principal.Key() && old.stream.Holds(offset) {
			d = old
		}
	default:
		reason = rejectMalformed
	}
	if d != nil {
		d.conn = conn
	}
	s.mu.Unlock()
	if d == nil {
		reject(reason)
		return
	}
	defer func() {
		s.mu.Lock()
		if d.conn == conn {
			d.conn = nil
			d.lostAt = time.Now()
		}
		s.mu.Unlock()
	}()

	welcome := make([]byte, 32)
	welcome[0] = 0x81
	raw, _ := base64.RawURLEncoding.DecodeString(token)
	copy(welcome[1:17], raw)
	binary.LittleEndian.PutUint32(welcome[20:24], uint32(resumeWindow.Milliseconds()))
	binary.LittleEndian.PutUint64(welcome[24:32], d.stream.Nonce)
	if conn.Write(ctx, websocket.MessageBinary, welcome) != nil {
		return
	}
	// Output only: the client never writes after its hello. Reading notices
	// it going (and answers pings).
	go func() {
		defer cancel()
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return
			}
		}
	}()
	for {
		chunk, ok := d.stream.Read(offset, 64<<10)
		if len(chunk) > 0 {
			if conn.Write(ctx, websocket.MessageBinary, chunk) != nil {
				return
			}
			offset += uint64(len(chunk))
			continue
		}
		if !ok {
			switch {
			case s.isClosed():
				// Shutting down: the block isn't gone, the server is
				// (and a restart may bring it back). Not 4000.
				conn.Close(websocket.StatusGoingAway, "server shutting down")
			case d.stream.Gone():
				conn.Close(statusBlockGone, "block closed")
			}
			return
		}
		select {
		case <-d.stream.Wait():
		case <-d.stream.Done():
		case <-ctx.Done():
			return
		}
	}
}
