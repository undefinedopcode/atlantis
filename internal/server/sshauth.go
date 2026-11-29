package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/undefinedopcode/atlantis/internal/accounts"
	"github.com/undefinedopcode/atlantis/internal/identity"
	"github.com/undefinedopcode/atlantis/internal/sshauth"
)

// Signing in with an SSH key (internal/sshauth has the format). The keys
// in the authorized keys file are the account's own: signed in with one, a
// caller is the account itself, as its own user on the socket is. Other
// people's keys are let in by the accounts file (ssh:SHA256:…).
//
// A sign-in gives a token; the client's control and data connections
// carry it (Authorization: Bearer). Who it is is fixed when each connection
// opens; a reload that takes the key away ends its tokens and closes its
// connections.

// signIn is one token's sign-in.
type signIn struct {
	principal identity.Principal
	expires   time.Time
}

// LoadAuthorizedKeys reads the authorized keys file (Options.
// AuthorizedKeysPath). On failure the previous keys stay.
func (s *Server) LoadAuthorizedKeys() error {
	if s.opts.AuthorizedKeysPath == "" {
		return nil
	}
	k, err := sshauth.LoadKeys(s.opts.AuthorizedKeysPath)
	if err != nil {
		return err
	}
	for _, why := range k.Skipped {
		s.opts.Logf("authorized keys: left out %s", why)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = k
	s.revokeLocked()
	return nil
}

// AuthorizedKeyCount is how many of the account's own keys may sign in.
func (s *Server) AuthorizedKeyCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys == nil {
		return 0
	}
	return len(s.keys.ByFP)
}

// sshEnabledLocked: some key could sign in.
func (s *Server) sshEnabledLocked() bool {
	return s.keys != nil && len(s.keys.ByFP) > 0 || s.policy != nil && s.policy.NamesAnyKey()
}

// ownKeyLocked: a caller signed in with one of the account's own keys.
func (s *Server) ownKeyLocked(p identity.Principal) bool {
	if p.Kind != "ssh" || s.keys == nil {
		return false
	}
	_, ok := s.keys.ByFP[p.Fingerprint]
	return ok
}

// keyAcceptableLocked: a key that may sign in from this address: the
// account's own (within its from= and expiry-time=), or one the accounts
// file names.
func (s *Server) keyAcceptableLocked(fingerprint, remote string) error {
	if s.keys != nil {
		if k, ok := s.keys.ByFP[fingerprint]; ok {
			return k.Allows(remote, time.Now())
		}
	}
	if s.policy != nil && s.policy.NamesKey(fingerprint) {
		return nil
	}
	return errors.New("key " + fingerprint + " isn't allowed to sign in here")
}

// secure: a request over TLS, or from this machine, where a key's token
// can travel.
func secure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if _, unix := identity.Conn(r).(*net.UnixConn); unix {
		return true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(host)
	return err == nil && ip != nil && ip.IsLoopback()
}

func sshRefuse(status int, code, format string, a ...any) *accounts.Refusal {
	r := accounts.Refuse(status, code, format, a...)
	r.Methods = []string{"ssh"}
	return r
}

// bearer is a request's sign-in token, if it carries one.
func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// signedInLocked: the principal a token stands for.
func (s *Server) signedInLocked(token string, r *http.Request) (identity.Principal, *accounts.Refusal) {
	in := s.signIns[token]
	if in == nil || time.Now().After(in.expires) {
		delete(s.signIns, token)
		return identity.Principal{}, sshRefuse(http.StatusUnauthorized, "authentication_expired",
			"the sign-in has expired or isn't known here: sign in again")
	}
	if err := s.keyAcceptableLocked(in.principal.Fingerprint, r.RemoteAddr); err != nil {
		return identity.Principal{}, sshRefuse(http.StatusUnauthorized, "authentication_expired", "%v", err)
	}
	return in.principal, nil
}

func (s *Server) authHandlers(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/auth/ssh/challenge", s.sshChallenge)
	mux.HandleFunc("POST /api/auth/ssh/login", s.sshLogin)
}

// authPrecheck: not from a browser, over a secure transport, with keys to
// sign in with.
func (s *Server) authPrecheck(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Origin") != "" {
		http.Error(w, "browser origins are not accepted", http.StatusForbidden)
		return false
	}
	if !secure(r) {
		accounts.Refuse(http.StatusForbidden, "insecure_transport",
			"signing in is only over TLS (an https:// endpoint) or from this machine").Write(w)
		return false
	}
	s.mu.Lock()
	enabled := s.sshEnabledLocked()
	s.mu.Unlock()
	if !enabled {
		accounts.Refuse(http.StatusNotFound, "authentication_unavailable", "no SSH keys may sign in here").Write(w)
		return false
	}
	return true
}

func (s *Server) sshChallenge(w http.ResponseWriter, r *http.Request) {
	if !s.authPrecheck(w, r) {
		return
	}
	ch := s.challenges.New()
	if ch == "" {
		accounts.Refuse(http.StatusServiceUnavailable, "busy", "too many sign-ins at once; try again shortly").Write(w)
		return
	}
	writeJSON(w, object{"version": sshauth.Version, "challenge": ch, "namespace": sshauth.Namespace,
		"host_id": s.hostID, "expires_in": int(sshauth.ChallengeLife / time.Second)})
}

func (s *Server) sshLogin(w http.ResponseWriter, r *http.Request) {
	if !s.authPrecheck(w, r) {
		return
	}
	var req struct {
		Version   int    `json:"version"`
		Challenge string `json:"challenge"`
		PublicKey string `json:"public_key"`
		Signature string `json:"signature"`
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err := json.Unmarshal(body, &req); err != nil || req.Version != sshauth.Version {
		accounts.Refuse(http.StatusBadRequest, "bad_request", "want {version: 1, challenge, public_key, signature}").Write(w)
		return
	}
	fail := func(format string, a ...any) {
		ref := sshRefuse(http.StatusUnauthorized, "authentication_failed", format, a...)
		s.opts.Logf("ssh sign-in from %s refused: %v", r.RemoteAddr, ref)
		ref.Write(w)
	}
	if !s.challenges.Take(req.Challenge) {
		fail("the challenge is unknown, used or expired: ask for a new one")
		return
	}
	claimed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.PublicKey))
	if err != nil {
		fail("public_key: %v", err)
		return
	}
	blob, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil {
		fail("signature: %v", err)
		return
	}
	key, err := sshauth.Verify(blob, sshauth.Message(req.Challenge, s.hostID))
	if err != nil {
		fail("%v", err)
		return
	}
	if string(key.Marshal()) != string(claimed.Marshal()) {
		fail("the signature is from another key than public_key")
		return
	}
	fp := ssh.FingerprintSHA256(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.keyAcceptableLocked(fp, r.RemoteAddr); err != nil {
		ref := sshRefuse(http.StatusForbidden, "key_not_authorized", "%v", err)
		s.opts.Logf("ssh sign-in from %s refused: %v", r.RemoteAddr, ref)
		ref.Write(w)
		return
	}
	p := identity.Principal{Kind: "ssh", Fingerprint: fp}
	if s.keys != nil {
		if k, ok := s.keys.ByFP[fp]; ok {
			p.Login = k.Comment
		}
	}
	token := sshauth.NewToken()
	s.signIns[token] = &signIn{principal: p, expires: time.Now().Add(sshauth.TokenLife)}
	for t, in := range s.signIns { // forget the ones that have run out
		if time.Now().After(in.expires) {
			delete(s.signIns, t)
		}
	}
	s.opts.Logf("ssh sign-in from %s with %s %s", r.RemoteAddr, fp, p.Login)
	writeJSON(w, object{"token": token, "expires_in": int(sshauth.TokenLife / time.Second), "fingerprint": fp,
		"own_key": s.ownKeyLocked(p)})
}

// forgetSignInsLocked drops the tokens of keys that may no longer sign in.
func (s *Server) forgetSignInsLocked() {
	for t, in := range s.signIns {
		if !s.knownKeyLocked(in.principal.Fingerprint) {
			delete(s.signIns, t)
		}
	}
}

// knownKeyLocked: a key still in the file or named by the accounts file
// (whatever its from= says about one address).
func (s *Server) knownKeyLocked(fp string) bool {
	if s.keys != nil {
		if _, ok := s.keys.ByFP[fp]; ok {
			return true
		}
	}
	return s.policy != nil && s.policy.NamesKey(fp)
}

func writeJSON(w http.ResponseWriter, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.Write(append(b, '\n'))
}
