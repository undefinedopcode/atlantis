package server

import (
	"fmt"
	"time"
)

// Idempotency keys (API revision 26, as Rex has them): session.create,
// new_window, new_split, new_layer and new_block take an optional
// idempotency_key, so a client can retry one without creating its result
// twice. A success is remembered per principal and per method, and a call
// with the same key gets that response again, creating nothing; only the
// key is compared, never the rest of the request. A failure isn't
// remembered. Keys live in memory for a while (idempotencyLife, at most
// idempotencyMax of them) and a restart forgets them. A client below
// revision 26 has the member ignored, as Rex does.

const (
	idempotencyRevision = 26
	maxIdempotencyKey   = 128 // bytes
	idempotencyLife     = 10 * time.Minute
	idempotencyMax      = 4096
)

var idempotentMethods = map[string]bool{"session.create": true, "session.new_window": true,
	"session.new_split": true, "session.new_layer": true, "session.new_block": true}

type idempotencyID struct{ principal, method, key string }

type idempotencyEntry struct {
	result any
	at     time.Time
}

// idempotencyKey reads a request's key: "" for none (left out, empty or
// null), or Rex's bad_request.
func idempotencyKey(method string, a object) (string, error) {
	v, ok := a["idempotency_key"]
	if !ok || v == nil {
		return "", nil
	}
	k, isStr := v.(string)
	if !isStr {
		return "", bad(fmt.Sprintf("decoding args for %q: idempotency_key must be a string", method))
	}
	if len(k) > maxIdempotencyKey {
		return "", bad(fmt.Sprintf("decoding args for %q: idempotency_key is %d bytes, and the limit is %d",
			method, len(k), maxIdempotencyKey))
	}
	return k, nil
}

// idempotentLocked runs a create through the key cache.
func (s *Server) idempotentLocked(c *client, method string, a object, run func() (any, error)) (any, error) {
	if c.revision < idempotencyRevision {
		return run()
	}
	key, err := idempotencyKey(method, a)
	if err != nil || key == "" {
		if err != nil {
			return nil, err
		}
		return run()
	}
	now := time.Now()
	id := idempotencyID{c.principal.Key(), method, key}
	if e, ok := s.idempotency[id]; ok && now.Sub(e.at) < idempotencyLife {
		return e.result, nil
	}
	out, err := run()
	if err != nil {
		return nil, err
	}
	if s.idempotency == nil {
		s.idempotency = map[idempotencyID]idempotencyEntry{}
	}
	if len(s.idempotency) >= idempotencyMax {
		s.pruneIdempotencyLocked(now)
	}
	s.idempotency[id] = idempotencyEntry{out, now}
	return out, nil
}

// pruneIdempotencyLocked drops expired keys, then the oldest until there's
// room for one more.
func (s *Server) pruneIdempotencyLocked(now time.Time) {
	for id, e := range s.idempotency {
		if now.Sub(e.at) >= idempotencyLife {
			delete(s.idempotency, id)
		}
	}
	for len(s.idempotency) >= idempotencyMax {
		var oldest idempotencyID
		var at time.Time
		for id, e := range s.idempotency {
			if at.IsZero() || e.at.Before(at) {
				oldest, at = id, e.at
			}
		}
		delete(s.idempotency, oldest)
	}
}
