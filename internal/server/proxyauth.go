package server

import (
	"context"
	"net/http"
	"reflect"
	"time"

	"github.com/undefinedopcode/atlantis/internal/accounts"
	"github.com/undefinedopcode/atlantis/internal/identity"
	"github.com/undefinedopcode/atlantis/internal/proxyauth"
)

// Callers through an identity-aware proxy (Cloudflare Access, Pomerium,
// oauth2-proxy), on a listener of their own (ProxyHandler): the proxy did
// the sign-in, and every request carries its signed token, which says who
// it let through. Nothing else is accepted there, not even anonymous
// callers from loopback (the proxy is on loopback), and the accounts file
// decides who of them may use the account (oidc:EMAIL, oidc:group:NAME,
// oidc:*). Who a caller is is fixed when the connection opens, as for
// Tailscale; a reload that changes the issuer closes their connections.

// LoadProxyConfig reads the auth proxy's configuration
// (Options.ProxyConfigPath). A missing file is none; a file that fails to
// load keeps the previous one.
func (s *Server) LoadProxyConfig() error {
	path := s.opts.ProxyConfigPath
	if path == "" {
		return nil
	}
	cfg, ok, err := proxyauth.Load(path)
	if err != nil {
		return err
	}
	var v *proxyauth.Verifier
	if ok {
		v = proxyauth.NewVerifier(cfg)
		if s.opts.ProxyClient != nil {
			v.Client = s.opts.ProxyClient
		}
	}
	s.mu.Lock()
	old := s.proxy
	if old != nil && v != nil && reflect.DeepEqual(old.Config, cfg) {
		v = old // the same: keep its keys
	}
	s.proxy = v
	s.revokeLocked()
	s.mu.Unlock()
	if v != nil && v != old {
		go func() {
			if err := v.Prefetch(context.Background()); err != nil {
				s.opts.Logf("auth proxy: %v (tried again when a caller comes)", err)
			}
		}()
	}
	return nil
}

// ProxyConfigured says which issuer's tokens the proxy listener takes ("":
// none).
func (s *Server) ProxyConfigured() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.proxy == nil {
		return ""
	}
	return s.proxy.Config.Issuer
}

// ProxyHandler serves the auth proxy's listener.
func (s *Server) ProxyHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/control", s.gateBy(s.proxyCaller, s.control))
	mux.HandleFunc("GET /api/data", s.gateBy(s.proxyCaller, s.data))
	mux.HandleFunc("GET /api/help", serveHelp)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok\n"))
	})
	return mux
}

// proxyCaller identifies a caller by the proxy's token.
func (s *Server) proxyCaller(w http.ResponseWriter, r *http.Request) (identity.Principal, bool) {
	if r.Header.Get("Origin") != "" {
		http.Error(w, "browser origins are not accepted", http.StatusForbidden)
		return identity.Principal{}, false
	}
	s.mu.Lock()
	v := s.proxy
	s.mu.Unlock()
	refuse := func(status int, code, format string, a ...any) (identity.Principal, bool) {
		ref := accounts.Refuse(status, code, format, a...)
		s.opts.Logf("auth proxy: refused %s: %v", r.RemoteAddr, ref)
		ref.Write(w)
		return identity.Principal{}, false
	}
	if v == nil {
		return refuse(http.StatusServiceUnavailable, "authentication_unavailable", "no auth proxy is configured here")
	}
	token := v.Token(r)
	if token == "" {
		return refuse(http.StatusUnauthorized, "authentication_required",
			"the auth proxy sent no identity (%s)", v.Config.Header)
	}
	id, err := v.Verify(r.Context(), token, time.Now())
	if err != nil {
		return refuse(http.StatusUnauthorized, "authentication_failed", "the auth proxy's identity: %v", err)
	}
	return identity.Principal{Kind: "oidc", User: id.Subject, Login: id.Email, Groups: id.Groups, Issuer: id.Issuer}, true
}

// proxyAdmitLocked: a proxy's caller is still from the issuer in force,
// and there is an accounts file to say who of them may come in.
func (s *Server) proxyAdmitLocked(p identity.Principal) *accounts.Refusal {
	if s.proxy == nil || s.proxy.Config.Issuer != p.Issuer {
		return accounts.Refuse(http.StatusUnauthorized, "authentication_expired",
			"tokens from %s are no longer accepted here", p.Issuer)
	}
	if s.policy == nil {
		return accounts.Refuse(http.StatusForbidden, "account_not_listed",
			"%s may not use this server: callers through the auth proxy need an accounts file entry (oidc:EMAIL)",
			callerOf(p).Display())
	}
	return nil
}
