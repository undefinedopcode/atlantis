package server

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"strings"

	"github.com/undefinedopcode/atlantis/internal/accounts"
	"github.com/undefinedopcode/atlantis/internal/identity"
	"github.com/undefinedopcode/atlantis/internal/proxyauth"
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
	case "ssh":
		return accounts.Caller{Kind: "ssh", Fingerprint: p.Fingerprint}
	case "ssh-cert":
		return accounts.Caller{Kind: "ssh-cert", Fingerprint: p.Fingerprint, KeyID: p.Login,
			CertPrincipals: p.CertPrincipals, CA: p.CA}
	case "oidc":
		return accounts.Caller{Kind: "oidc", Login: p.Login, UserID: p.User, Groups: p.Groups}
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
	if p.Kind == "ssh" || p.Kind == "ssh-cert" {
		if err := s.acceptableLocked(p, ""); err != nil {
			return sshRefuse(http.StatusUnauthorized, "authentication_expired", "%v", err)
		}
	}
	if p.Kind == "oidc" {
		if r := s.proxyAdmitLocked(p); r != nil {
			return r
		}
	}
	// The server's own user, on its socket, is the account itself; so is a
	// caller signed in with one of its own SSH keys, or a certificate
	// naming it.
	if s.policy != nil && !p.Local() && !s.ownLocked(p) {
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
	s.forgetSignInsLocked()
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
	return s.gateBy(s.caller, next)
}

// gateBy is gate, with callers identified by identify.
func (s *Server) gateBy(identify func(http.ResponseWriter, *http.Request) (identity.Principal, bool), next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := identify(w, r)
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
			if p.Kind == "anonymous" && (refusal.Code == "account_not_listed" || refusal.Code == "account_not_permitted") {
				refusal.Methods = s.methodsLocked() // signing in might help
			}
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

// caller identifies a request's caller: by its sign-in token if it carries
// one, else as the transport does. A caller the transport refuses is told
// it may sign in, when it may.
func (s *Server) caller(w http.ResponseWriter, r *http.Request) (identity.Principal, bool) {
	if token := bearer(r); token != "" {
		s.mu.Lock()
		oidc := s.oidc != nil
		s.mu.Unlock()
		if r.Header.Get("Origin") != "" {
			http.Error(w, "browser origins are not accepted", http.StatusForbidden)
			return identity.Principal{}, false
		}
		if !secure(r) {
			accounts.Refuse(http.StatusForbidden, "insecure_transport",
				"a sign-in is only accepted over TLS (an https:// endpoint) or from this machine").Write(w)
			return identity.Principal{}, false
		}
		if oidc && proxyauth.LooksLikeJWT(token) {
			return s.oidcCaller(w, r, token)
		}
		s.mu.Lock()
		p, refusal := s.signedInLocked(token, r)
		s.mu.Unlock()
		if refusal != nil {
			s.opts.Logf("refused %s: %v", r.RemoteAddr, refusal)
			refusal.Write(w)
			return p, false
		}
		return p, true
	}
	if r.Header.Get("Origin") == "" {
		if _, err := s.opts.Identity.From(r); err != nil {
			s.mu.Lock()
			methods := s.methodsLocked()
			s.mu.Unlock()
			if len(methods) > 0 && secure(r) {
				s.opts.Logf("refused %s: %v (told to sign in)", r.RemoteAddr, err)
				ref := accounts.Refuse(http.StatusUnauthorized, "authentication_required", "sign in (%s)", strings.Join(methods, " or "))
				ref.Methods = methods
				ref.Write(w)
				return identity.Principal{}, false
			}
		}
	}
	return s.refuse(w, r)
}
