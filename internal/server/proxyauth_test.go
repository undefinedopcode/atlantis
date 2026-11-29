package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/undefinedopcode/atlantis/internal/identity"
)

// testIssuer stands in for Cloudflare Access: an ES256 key, its JWKS, and
// tokens.
type testIssuer struct {
	key *ecdsa.PrivateKey
	url string // the JWKS
}

func newTestIssuer(t *testing.T) *testIssuer {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b64 := base64.RawURLEncoding
	jwks, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256",
		"x": b64.EncodeToString(k.X.FillBytes(make([]byte, 32))), "y": b64.EncodeToString(k.Y.FillBytes(make([]byte, 32)))}}})
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(jwks) }))
	t.Cleanup(hs.Close)
	return &testIssuer{key: k, url: hs.URL}
}

func (is *testIssuer) token(iss, email string, groups ...string) string {
	return is.tokenFor(iss, "app", email, time.Hour, groups...)
}

func (is *testIssuer) tokenFor(iss, aud, email string, life time.Duration, groups ...string) string {
	b64 := base64.RawURLEncoding
	head, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": "k1"})
	body, _ := json.Marshal(map[string]any{"iss": iss, "aud": aud, "sub": "sub-" + email, "email": email, "groups": groups,
		"exp": time.Now().Add(life).Unix()})
	signed := b64.EncodeToString(head) + "." + b64.EncodeToString(body)
	d := sha256.Sum256([]byte(signed))
	r, s, _ := ecdsa.Sign(rand.Reader, is.key, d[:])
	return signed + "." + b64.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

// dialProxy connects to the proxy listener as the proxy would, with its
// header (none if token is "").
func dialProxy(t *testing.T, url, token string) (*rex, int, map[string]any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h := http.Header{}
	if token != "" {
		h.Set("Cf-Access-Jwt-Assertion", token)
	}
	c, resp, err := websocket.Dial(ctx, url+"/api/control", &websocket.DialOptions{Subprotocols: []string{controlProtocol}, HTTPHeader: h})
	if err != nil {
		if resp == nil {
			t.Fatal(err)
		}
		var m map[string]any
		b, _ := io.ReadAll(resp.Body)
		json.Unmarshal(b, &m)
		return nil, resp.StatusCode, m
	}
	t.Cleanup(func() { c.CloseNow() })
	r := &rex{t: t, conn: c}
	r.write(map[string]any{"type": "hello", "api_revision": apiRevision, "api_min_revision": 8,
		"client": map[string]any{"name": "test", "kind": "app", "platform": "linux"}})
	if r.welcome = r.read(); r.welcome["type"] != "welcome" {
		t.Fatalf("no welcome: %v", r.welcome)
	}
	return r, 200, nil
}

func TestProxyAuth(t *testing.T) {
	dir := t.TempDir()
	cfgPath, accountsPath := filepath.Join(dir, "auth-proxy.jsonc"), filepath.Join(dir, "accounts.jsonc")
	is := newTestIssuer(t)
	srv, mainURL := startWith(t, Options{ProxyConfigPath: cfgPath, AccountsPath: accountsPath})
	hs := httptest.NewUnstartedServer(srv.ProxyHandler())
	hs.Config.ConnContext = identity.ConnContext
	hs.Start()
	t.Cleanup(hs.Close)
	url := "ws" + strings.TrimPrefix(hs.URL, "http")
	const iss = "https://team.example"
	writeCfg := func(issuer string) {
		os.WriteFile(cfgPath, []byte(`{"version": 1, "header": "Cf-Access-Jwt-Assertion", "issuer": "`+issuer+`",
			"audience": "app", "jwks_url": "`+is.url+`"}`), 0o600)
		if err := srv.LoadProxyConfig(); err != nil {
			t.Fatal(err)
		}
	}

	// Not configured.
	if _, st, m := dialProxy(t, url, is.token(iss, "alice@example.com")); st != 503 || m["code"] != "authentication_unavailable" {
		t.Fatalf("unconfigured: %d %v", st, m)
	}
	writeCfg(iss)
	// No accounts file: nobody through the proxy.
	if _, st, m := dialProxy(t, url, is.token(iss, "alice@example.com")); st != 403 || !strings.Contains(m["error"].(string), "oidc:EMAIL") {
		t.Fatalf("no accounts file: %d %v", st, m)
	}
	writeAccounts(t, accountsPath, `{"version": 1, "accounts": {"`+self().Name+`": {"principals": ["oidc:Alice@Example.com", "oidc:group:eng"]}}}`)
	if err := srv.LoadAccounts(); err != nil {
		t.Fatal(err)
	}
	alice, st, m := dialProxy(t, url, is.token(iss, "alice@example.com"))
	if alice == nil {
		t.Fatalf("alice: %d %v", st, m)
	}
	if p := alice.must("server.whoami", map[string]any{})["principal"].(map[string]any); p["kind"] != "oidc" ||
		p["display"] != "alice@example.com" || p["issuer"] != iss || p["subject"] != "sub-alice@example.com" {
		t.Fatalf("whoami: %v", p)
	}
	bob, st, m := dialProxy(t, url, is.token(iss, "bob@example.com", "eng"))
	if bob == nil {
		t.Fatalf("bob, in eng: %d %v", st, m)
	}

	// Refused: someone not listed; no header (the proxy's own address is
	// loopback, and that's no reason); a token from another issuer; a
	// forged one.
	if _, st, m := dialProxy(t, url, is.token(iss, "carol@example.com", "sales")); st != 403 || m["code"] != "account_not_listed" {
		t.Fatalf("carol: %d %v", st, m)
	}
	if _, st, m := dialProxy(t, url, ""); st != 401 || m["code"] != "authentication_required" {
		t.Fatalf("no header: %d %v", st, m)
	}
	if _, st, m := dialProxy(t, url, is.token("https://evil.example", "alice@example.com")); st != 401 || m["code"] != "authentication_failed" {
		t.Fatalf("another issuer: %d %v", st, m)
	}
	forged := newTestIssuer(t).token(iss, "alice@example.com")
	if _, st, m := dialProxy(t, url, forged); st != 401 || !strings.Contains(m["error"].(string), "doesn't verify") {
		t.Fatalf("forged: %d %v", st, m)
	}
	// The header means nothing on the ordinary listeners.
	if r, _, _ := dialProxy(t, mainURL, is.token(iss, "carol@example.com")); r != nil {
		t.Fatal("the proxy's header was taken on the main listener")
	}

	// Taken out of the accounts file: closed. Another issuer: closed.
	writeAccounts(t, accountsPath, `{"version": 1, "accounts": {"`+self().Name+`": {"principals": ["oidc:group:eng"]}}}`)
	srv.LoadAccounts()
	if !alice.closed() {
		t.Fatal("alice still connected after leaving the accounts file")
	}
	if bob.closed() {
		t.Fatal("bob closed")
	}
	writeCfg("https://other.example")
	if !bob.closed() {
		t.Fatal("bob still connected after the issuer changed")
	}
	// A configuration that fails to load keeps the one in force.
	os.WriteFile(cfgPath, []byte(`{"version": 1}`), 0o600)
	if err := srv.LoadProxyConfig(); err == nil || srv.ProxyConfigured() != "https://other.example" {
		t.Fatalf("bad configuration: %v %q", err, srv.ProxyConfigured())
	}
}
