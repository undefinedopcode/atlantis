package server

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"time"

	"github.com/undefinedopcode/atlantis/internal/accounts"
	"github.com/undefinedopcode/atlantis/internal/identity"
	"github.com/undefinedopcode/atlantis/internal/proxyauth"
)

// Native OIDC sign-in (internal/proxyauth has the checks): a client signs
// in to an identity provider the configuration names and sends the ID
// token, as Authorization: Bearer, on its control and data connections,
// over TLS or from this machine. Callers are oidc principals, as through an
// auth proxy, and only the accounts file lets them in. GET /api/auth/oidc
// tells clients which providers, and the apps registered with them, to
// sign in with; a refusal that signing in might help names "oidc" among its
// methods.

// oidcTrust is the issuers whose ID tokens are taken.
type oidcTrust struct {
	cfg       *proxyauth.OIDCConfig
	verifiers map[string]*proxyauth.Verifier // by issuer
}

// LoadOIDCConfig reads the OIDC configuration (Options.OIDCConfigPath). A
// missing file is none; one that fails to load keeps the previous one.
func (s *Server) LoadOIDCConfig() error {
	path := s.opts.OIDCConfigPath
	if path == "" {
		return nil
	}
	cfg, ok, err := proxyauth.LoadOIDC(path)
	if err != nil {
		return err
	}
	var t *oidcTrust
	var fresh []*proxyauth.Verifier
	s.mu.Lock()
	if ok {
		t = &oidcTrust{cfg: cfg, verifiers: map[string]*proxyauth.Verifier{}}
		for _, is := range cfg.Issuers {
			c := is.Config()
			if s.oidc != nil {
				if old := s.oidc.verifiers[is.Issuer]; old != nil && reflect.DeepEqual(old.Config, c) {
					t.verifiers[is.Issuer] = old // the same: keep its keys
					continue
				}
			}
			v := proxyauth.NewVerifier(c)
			if s.opts.ProxyClient != nil {
				v.Client = s.opts.ProxyClient
			}
			t.verifiers[is.Issuer] = v
			fresh = append(fresh, v)
		}
	}
	s.oidc = t
	s.revokeLocked()
	s.mu.Unlock()
	for _, v := range fresh {
		go func(v *proxyauth.Verifier) {
			if err := v.Prefetch(context.Background()); err != nil {
				s.opts.Logf("oidc: %s: %v (tried again when a caller comes)", v.Config.Issuer, err)
			}
		}(v)
	}
	return nil
}

// OIDCIssuers lists the issuers whose ID tokens are taken.
func (s *Server) OIDCIssuers() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.oidc == nil {
		return nil
	}
	var out []string
	for _, is := range s.oidc.cfg.Issuers {
		out = append(out, is.Issuer)
	}
	return out
}

// methodsLocked: the ways a refused caller might sign in here.
func (s *Server) methodsLocked() []string {
	var m []string
	if s.sshEnabledLocked() {
		m = append(m, "ssh")
	}
	if s.oidc != nil {
		m = append(m, "oidc")
	}
	return m
}

// oidcCaller identifies a caller by its ID token.
func (s *Server) oidcCaller(w http.ResponseWriter, r *http.Request, token string) (identity.Principal, bool) {
	iss := proxyauth.UnverifiedIssuer(token)
	s.mu.Lock()
	v := s.oidc.verifiers[iss]
	s.mu.Unlock()
	refuse := func(code, format string, a ...any) (identity.Principal, bool) {
		ref := accounts.Refuse(http.StatusUnauthorized, code, format, a...)
		ref.Methods = []string{"oidc"}
		s.opts.Logf("oidc: refused %s: %v", r.RemoteAddr, ref)
		ref.Write(w)
		return identity.Principal{}, false
	}
	if v == nil {
		return refuse("authentication_failed", "tokens issued by %q aren't taken here", iss)
	}
	id, err := v.Verify(r.Context(), token, time.Now())
	if errors.Is(err, proxyauth.ErrExpired) {
		return refuse("authentication_expired", "the ID token has expired: sign in again (%v)", err)
	}
	if err != nil {
		return refuse("authentication_failed", "the ID token: %v", err)
	}
	return identity.Principal{Kind: "oidc", User: id.Subject, Login: id.Email, Groups: id.Groups, Issuer: id.Issuer}, true
}

// issuerTrustedLocked: tokens from this issuer are still taken, through
// the auth proxy or signed in natively.
func (s *Server) issuerTrustedLocked(issuer string) bool {
	if s.proxy != nil && s.proxy.Config.Issuer == issuer {
		return true
	}
	return s.oidc != nil && s.oidc.verifiers[issuer] != nil
}

// oidcInfo answers GET /api/auth/oidc: whom to sign in with.
func (s *Server) oidcInfo(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	t := s.oidc
	s.mu.Unlock()
	if t == nil {
		accounts.Refuse(http.StatusNotFound, "authentication_unavailable", "no OIDC sign-in here").Write(w)
		return
	}
	var issuers []map[string]any
	for _, is := range t.cfg.Issuers {
		o := map[string]any{"issuer": is.Issuer, "client_id": is.ClientID, "scopes": is.Scopes}
		if is.ClientSecret != "" {
			o["client_secret"] = is.ClientSecret
		}
		issuers = append(issuers, o)
	}
	writeJSON(w, map[string]any{"version": 1, "issuers": issuers})
}
