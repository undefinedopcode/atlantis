package server

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"os/user"
	"strconv"

	"github.com/undefinedopcode/atlantis/internal/accounts"
	"github.com/undefinedopcode/atlantis/internal/identity"
)

// Who may connect, beyond the transport's own rules (docs/identity.md): an
// accounts file in the format of Rex's login server. atlantis serves only
// the account it runs as, so the file decides who may use that account.
// Without a file, the transport's rules alone apply. Either way a client
// may name the account it wants (the rex.as.ACCOUNT subprotocol), and only
// this server's own account is served.
//
// Each admitted connection is kept with what it asked for, so that a
// reload closes the connections whose access it removed.

// live is one admitted connection.
type live struct {
	principal identity.Principal
	requested string
	cancel    context.CancelFunc
}

// LoadAccounts reads the accounts file (Options.AccountsPath). A missing
// file is no policy, unless one was in force: then, as for any other
// failure, the previous policy stays.
func (s *Server) LoadAccounts() error {
	path := s.opts.AccountsPath
	if path == "" {
		return nil
	}
	p, err := accounts.Load(path)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && s.policy == nil && !s.opts.AccountsRequired {
			return nil
		}
		return err
	}
	s.policy = p
	s.revokeLocked()
	return nil
}

// AccountsActive says whether an accounts file is in force: then every
// caller a listener can identify reaches the file, which decides.
func (s *Server) AccountsActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policy != nil
}

// self is the account this server runs as.
func self() accounts.User {
	u := accounts.User{Name: strconv.Itoa(os.Getuid()), UID: os.Getuid()}
	if cur, err := user.Current(); err == nil {
		u.Name = cur.Username
	}
	return u
}

func lookupAccount(name string) (accounts.User, bool) {
	u, err := user.Lookup(name)
	if err != nil {
		return accounts.User{}, false
	}
	uid, _ := strconv.Atoi(u.Uid)
	return accounts.User{Name: u.Username, UID: uid}, true
}

func callerOf(p identity.Principal) accounts.Caller {
	switch p.Kind {
	case "unix":
		return accounts.Caller{Kind: "peer", UID: p.UID}
	case "tailscale":
		c := accounts.Caller{Kind: "tailscale", Node: p.Node, Tags: p.Tags}
		if len(p.Tags) == 0 {
			c.Login, c.UserID = p.Login, p.User
		}
		return c
	}
	return accounts.Caller{Kind: "anonymous"}
}

// admitLocked decides whether a caller, asking for an account (empty:
// none), may use this server.
func (s *Server) admitLocked(p identity.Principal, requested string) *accounts.Refusal {
	me := s.self
	name := requested
	// The server's own user, on its socket, is the account itself.
	if s.policy != nil && !p.Local() {
		var r *accounts.Refusal
		if name, r = s.policy.Choose(callerOf(p), requested, lookupAccount); r != nil {
			return r
		}
	}
	if name != "" && name != me.Name {
		if _, found := lookupAccount(name); !found {
			return accounts.Refuse(http.StatusBadRequest, "account_unknown", "no account named %s", name)
		}
		return accounts.Refuse(http.StatusForbidden, "account_unavailable",
			"account %s is not served here: this server runs as %s", name, me.Name)
	}
	return nil
}

// revokeLocked closes every connection the policy no longer admits.
func (s *Server) revokeLocked() {
	for l := range s.live {
		if r := s.admitLocked(l.principal, l.requested); r != nil {
			s.opts.Logf("closing a connection whose access was removed: %v", r)
			l.cancel()
			delete(s.live, l)
		}
	}
}

// gate identifies a request's caller and lets it in only if the transport
// and the accounts file allow it; the connection is then kept until it
// ends, so that a reload can close it.
func (s *Server) gate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.refuse(w, r)
		if !ok {
			return
		}
		requested, refusal := accounts.Requested(r)
		ctx, cancel := context.WithCancel(identity.With(r.Context(), p))
		defer cancel()
		l := &live{principal: p, requested: requested, cancel: cancel}
		s.mu.Lock()
		if refusal == nil {
			refusal = s.admitLocked(p, requested)
		}
		if refusal == nil {
			s.live[l] = struct{}{}
		}
		s.mu.Unlock()
		if refusal != nil {
			s.opts.Logf("refused %s (%s, account %q): %v", r.RemoteAddr, callerOf(p).Display(), requested, refusal)
			refusal.Write(w)
			return
		}
		defer func() {
			s.mu.Lock()
			delete(s.live, l)
			s.mu.Unlock()
		}()
		next(w, r.WithContext(ctx))
	}
}
