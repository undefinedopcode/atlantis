package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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

// Signing in with an SSH key or certificate (internal/sshauth has the
// format). The keys in the authorized keys file are the account's own:
// signed in with one, a caller is the account itself, as its own user on
// the socket is. Other people's keys are let in by the accounts file
// (ssh:SHA256:…).
//
// Certificates are signed by a trusted CA: a cert-authority line in the
// authorized keys file, or a key in the trusted CA keys file. One that
// names the account (as sshd: a principal that is its name, or one the
// cert-authority line's principals= lists) is the account itself; others
// are let in by the accounts file (sshcert:PRINCIPAL, sshcert:ca:SHA256:…).
//
// A sign-in gives a token; the client's control and data connections
// carry it (Authorization: Bearer). A certificate's token ends when it
// does. Who it is is fixed when each connection opens, so an open
// connection outlives its certificate, as with sshd; a reload that takes
// the key or CA away (or revokes them) ends its tokens and closes its
// connections.

// signIn is one token's sign-in.
type signIn struct {
	principal identity.Principal
	expires   time.Time
}

// sshTrust is what may sign in: the account's keys and CAs, other trusted
// CAs, and revoked keys.
type sshTrust struct {
	keys    *sshauth.Keys
	cas     sshauth.CAs // the trusted CA keys file's
	revoked sshauth.Revoked
}

// allCAs: cert-authority lines and the trusted CA keys file.
func (t *sshTrust) allCAs() sshauth.CAs {
	all := sshauth.CAs{}
	for fp, ca := range t.cas {
		all[fp] = ca
	}
	for fp, ca := range t.keys.CAs {
		all[fp] = ca
	}
	return all
}

// LoadAuthorizedKeys reads the authorized keys, trusted CA keys and
// revoked keys files (Options). If any fails to load, all three stay as
// they were.
func (s *Server) LoadAuthorizedKeys() error {
	t := &sshTrust{keys: &sshauth.Keys{ByFP: map[string]sshauth.Key{}, CAs: sshauth.CAs{}},
		cas: sshauth.CAs{}, revoked: sshauth.Revoked{}}
	var err error
	if p := s.opts.AuthorizedKeysPath; p != "" {
		if t.keys, err = sshauth.LoadKeys(p); err != nil {
			return err
		}
		for _, why := range t.keys.Skipped {
			s.opts.Logf("authorized keys: left out %s", why)
		}
	}
	if p := s.opts.TrustedCAKeysPath; p != "" {
		if t.cas, _, err = sshauth.LoadCAs(p); err != nil {
			return err
		}
	}
	if p := s.opts.RevokedKeysPath; p != "" {
		if t.revoked, _, err = sshauth.LoadRevoked(p); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trust = t
	s.revokeLocked()
	return nil
}

// AuthorizedKeyCount is how many of the account's own keys, and trusted
// CAs, may sign in.
func (s *Server) AuthorizedKeyCount() (keys, cas int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.trust == nil {
		return 0, 0
	}
	return len(s.trust.keys.ByFP), len(s.trust.allCAs())
}

// sshEnabledLocked: some key or certificate could sign in.
func (s *Server) sshEnabledLocked() bool {
	if s.trust != nil && (len(s.trust.keys.ByFP) > 0 || len(s.trust.allCAs()) > 0) {
		return true
	}
	return s.policy != nil && s.policy.NamesAnyKey()
}

// checkCertLocked checks a certificate against the trust in force: at now
// from remote, or (remote "") as when a connection opened with it, for one
// that is open: then only the trust is checked again, not the time.
func (s *Server) checkCertLocked(cert *ssh.Certificate, remote string, now time.Time) (sshauth.CertResult, error) {
	if s.trust == nil || cert == nil {
		return sshauth.CertResult{}, errors.New("no certificate authorities are trusted here")
	}
	if remote == "" {
		now = time.Unix(int64(cert.ValidAfter), 0)
	}
	return sshauth.CheckCert(cert, s.trust.allCAs(), s.trust.revoked, s.self.Name, remote, now)
}

// ownLocked: a caller signed in with one of the account's own keys, or a
// certificate naming the account.
func (s *Server) ownLocked(p identity.Principal) bool {
	switch p.Kind {
	case "ssh":
		if s.trust == nil || s.trust.revoked.HasFingerprint(p.Fingerprint) {
			return false
		}
		_, ok := s.trust.keys.ByFP[p.Fingerprint]
		return ok
	case "ssh-cert":
		res, err := s.checkCertLocked(p.Cert, "", time.Time{})
		return err == nil && res.Own
	}
	return false
}

// acceptableLocked: a key or certificate caller that may sign in from
// remote (or, remote "", stay connected): the account's own (a key within
// its from= and expiry-time=), or one the accounts file names; never a
// revoked one.
func (s *Server) acceptableLocked(p identity.Principal, remote string) error {
	switch p.Kind {
	case "ssh":
		if s.trust != nil && s.trust.revoked.HasFingerprint(p.Fingerprint) {
			return fmt.Errorf("key %s is revoked", p.Fingerprint)
		}
		if s.trust != nil {
			if k, ok := s.trust.keys.ByFP[p.Fingerprint]; ok {
				if remote == "" {
					return nil
				}
				return k.Allows(remote, time.Now())
			}
		}
		if s.policy != nil && s.policy.NamesKey(p.Fingerprint) {
			return nil
		}
		return fmt.Errorf("key %s isn't allowed to sign in here", p.Fingerprint)
	case "ssh-cert":
		res, err := s.checkCertLocked(p.Cert, remote, time.Now())
		if err != nil {
			return err
		}
		if res.Own || s.policy != nil && s.policy.NamesCert(callerOf(p)) {
			return nil
		}
		return fmt.Errorf("certificate %q (principals %s) isn't let in here: none of its principals is %s, and the accounts file doesn't name it",
			p.Login, strings.Join(p.CertPrincipals, ", "), s.self.Name)
	}
	return errors.New("not signed in with a key")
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
	if err := s.acceptableLocked(in.principal, r.RemoteAddr); err != nil {
		return identity.Principal{}, sshRefuse(http.StatusUnauthorized, "authentication_expired", "%v", err)
	}
	return in.principal, nil
}

func (s *Server) authHandlers(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/auth/ssh/challenge", s.sshChallenge)
	mux.HandleFunc("POST /api/auth/ssh/login", s.sshLogin)
	mux.HandleFunc("GET /api/auth/oidc", s.oidcInfo)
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
	// Whether certificates may sign in (a CA is trusted): a client whose
	// keys are all refused can then say why, and get a new certificate.
	s.mu.Lock()
	certs := s.trust != nil && len(s.trust.allCAs()) > 0
	s.mu.Unlock()
	writeJSON(w, object{"version": sshauth.Version, "challenge": ch, "namespace": sshauth.Namespace,
		"host_id": s.hostID, "expires_in": int(sshauth.ChallengeLife / time.Second), "certificates": certs})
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
	now := time.Now()
	p := identity.Principal{Kind: "ssh", Fingerprint: ssh.FingerprintSHA256(key)}
	expires := now.Add(sshauth.TokenLife)
	reply := object{}
	if cert, ok := key.(*ssh.Certificate); ok {
		p = identity.Principal{Kind: "ssh-cert", Fingerprint: ssh.FingerprintSHA256(cert.Key), Login: cert.KeyId,
			CertPrincipals: cert.ValidPrincipals, Serial: cert.Serial, CA: ssh.FingerprintSHA256(cert.SignatureKey), Cert: cert}
		c := object{"key_id": cert.KeyId, "principals": cert.ValidPrincipals, "serial": cert.Serial, "ca": p.CA}
		if end := sshauth.Expiry(cert); !end.IsZero() {
			c["valid_before"] = end.UTC().Format(time.RFC3339)
			if end.Before(expires) {
				expires = end
			}
		}
		reply["certificate"] = c
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.acceptableLocked(p, r.RemoteAddr); err != nil {
		ref := sshRefuse(http.StatusForbidden, "key_not_authorized", "%v", err)
		s.opts.Logf("ssh sign-in from %s refused: %v", r.RemoteAddr, ref)
		ref.Write(w)
		return
	}
	if p.Kind == "ssh" {
		if k, ok := s.trust.keys.ByFP[p.Fingerprint]; ok {
			p.Login = k.Comment
		}
	}
	token := sshauth.NewToken()
	s.signIns[token] = &signIn{principal: p, expires: expires}
	for t, in := range s.signIns { // forget the ones that have run out
		if now.After(in.expires) {
			delete(s.signIns, t)
		}
	}
	what := p.Fingerprint + " " + p.Login
	if p.Kind == "ssh-cert" {
		what = fmt.Sprintf("certificate %q (%s) for %s, from CA %s", p.Login, strings.Join(p.CertPrincipals, ", "), p.Fingerprint, p.CA)
	}
	s.opts.Logf("ssh sign-in from %s with %s", r.RemoteAddr, what)
	reply["token"], reply["expires_in"], reply["fingerprint"], reply["own_key"] =
		token, int(expires.Sub(now)/time.Second), p.Fingerprint, s.ownLocked(p)
	writeJSON(w, reply)
}

// forgetSignInsLocked drops the tokens of keys and certificates that may
// no longer sign in.
func (s *Server) forgetSignInsLocked() {
	for t, in := range s.signIns {
		if s.acceptableLocked(in.principal, "") != nil {
			delete(s.signIns, t)
		}
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.Write(append(b, '\n'))
}
