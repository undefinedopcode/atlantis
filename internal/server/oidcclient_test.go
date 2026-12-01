package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	atl "github.com/undefinedopcode/atlantis/pkg/client"
)

// testIdP is an identity provider for the client's sign-in: discovery,
// an authorization endpoint that signs alice in at once, and a token
// endpoint that checks PKCE and renews with a refresh token.
type testIdP struct {
	*httptest.Server
	mu        sync.Mutex
	challenge string // the last authorization's
	refreshes int
	deny      bool // the refresh token's no good
}

func newTestIdP(t *testing.T, is *testIssuer) *testIdP {
	p := &testIdP{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		iss := p.URL
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": iss, "authorization_endpoint": iss + "/authorize",
				"token_endpoint": iss + "/token"})
		case "/authorize":
			q := r.URL.Query()
			if q.Get("client_id") != "app" || q.Get("code_challenge_method") != "S256" || !strings.Contains(q.Get("scope"), "openid") {
				http.Error(w, "bad request", 400)
				return
			}
			p.mu.Lock()
			p.challenge = q.Get("code_challenge")
			p.mu.Unlock()
			back, _ := url.Parse(q.Get("redirect_uri"))
			bq := back.Query()
			bq.Set("code", "the-code")
			bq.Set("state", q.Get("state"))
			back.RawQuery = bq.Encode()
			http.Redirect(w, r, back.String(), http.StatusFound)
		case "/token":
			r.ParseForm()
			p.mu.Lock()
			defer p.mu.Unlock()
			switch r.Form.Get("grant_type") {
			case "authorization_code":
				sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
				if r.Form.Get("code") != "the-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != p.challenge ||
					r.Form.Get("client_secret") != "not-secret" {
					w.WriteHeader(400)
					json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant", "error_description": "PKCE failed"})
					return
				}
			case "refresh_token":
				if p.deny || r.Form.Get("refresh_token") != "refresh-1" {
					w.WriteHeader(400)
					json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
					return
				}
				p.refreshes++
			}
			json.NewEncoder(w).Encode(map[string]any{"id_token": is.tokenFor(iss, "app", "alice@example.com", time.Hour),
				"refresh_token": "refresh-1", "expires_in": 3600})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(p.Close)
	return p
}

// SignInOIDC, as an app uses it: in the browser (here, a client following
// the redirects), the ID token taken by the server; renewed with the
// refresh token without the browser; a refresh token that's no good sends
// it to the browser again.
func TestSignInOIDCClient(t *testing.T) {
	dir := t.TempDir()
	cfgPath, accountsPath := filepath.Join(dir, "oidc.jsonc"), filepath.Join(dir, "accounts.jsonc")
	is := newTestIssuer(t)
	idp := newTestIdP(t, is)
	os.WriteFile(cfgPath, []byte(`{"version": 1, "issuers": [{"issuer": "`+idp.URL+`", "client_id": "app",
		"client_secret": "not-secret", "jwks_url": "`+is.url+`"}]}`), 0o600)
	writeAccounts(t, accountsPath, `{"version": 1, "accounts": {"`+self().Name+`": {"principals": ["oidc:alice@example.com"]}}}`)
	srv, wsURL := startWith(t, Options{OIDCConfigPath: cfgPath, AccountsPath: accountsPath})
	if err := srv.LoadOIDCConfig(); err != nil {
		t.Fatal(err)
	}
	if err := srv.LoadAccounts(); err != nil {
		t.Fatal(err)
	}
	ep, _ := atl.ParseEndpoint(wsURL, "")
	opened := 0
	browser := func(u string) error {
		opened++
		resp, err := http.Get(u) // follows the redirect to the loopback callback
		if err != nil {
			return err
		}
		resp.Body.Close()
		return nil
	}
	ctx := context.Background()
	in, err := atl.SignInOIDC(ctx, ep, atl.OIDCOptions{Open: browser})
	if err != nil {
		t.Fatal(err)
	}
	if opened != 1 || in.Who != "alice@example.com" || in.Issuer != idp.URL || in.RefreshToken != "refresh-1" ||
		time.Until(in.Expires) < 50*time.Minute || in.Renewed {
		t.Fatalf("signed in %+v (opened %d)", in, opened)
	}
	alice, err := connectWith(t, wsURL, in.IDToken)
	if err != nil {
		t.Fatal(err)
	}
	if p := alice.must("server.whoami", map[string]any{})["principal"].(map[string]any); p["email"] != "alice@example.com" {
		t.Fatalf("whoami %v", p)
	}

	// Renewed: no browser.
	again, err := atl.SignInOIDC(ctx, ep, atl.OIDCOptions{Open: browser, Issuer: in.Issuer, RefreshToken: in.RefreshToken})
	idp.mu.Lock()
	refreshes := idp.refreshes
	idp.mu.Unlock()
	if err != nil || !again.Renewed || opened != 1 || refreshes != 1 {
		t.Fatalf("renewed %+v: %v (opened %d)", again, err, opened)
	}
	// The refresh token refused: the browser.
	idp.mu.Lock()
	idp.deny = true
	idp.mu.Unlock()
	if _, err := atl.SignInOIDC(ctx, ep, atl.OIDCOptions{Open: browser, Issuer: in.Issuer, RefreshToken: in.RefreshToken}); err != nil || opened != 2 {
		t.Fatalf("after a refused refresh: %v (opened %d)", err, opened)
	}
	// The user says no: the provider's reason.
	no := func(u string) error {
		q, _ := url.Parse(u)
		back, _ := url.Parse(q.Query().Get("redirect_uri"))
		back.RawQuery = url.Values{"state": {q.Query().Get("state")}, "error": {"access_denied"},
			"error_description": {"the user said no"}}.Encode()
		go http.Get(back.String())
		return nil
	}
	if _, err := atl.SignInOIDC(ctx, ep, atl.OIDCOptions{Open: no}); err == nil || !strings.Contains(err.Error(), "the user said no") {
		t.Fatalf("denied: %v", err)
	}
	// Nobody comes back: it gives up.
	if _, err := atl.SignInOIDC(ctx, ep, atl.OIDCOptions{Open: func(string) error { return nil }, Timeout: 200 * time.Millisecond}); err == nil ||
		!strings.Contains(err.Error(), "took longer") {
		t.Fatalf("timed out: %v", err)
	}
}
