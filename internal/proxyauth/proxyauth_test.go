package proxyauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

var b64 = base64.RawURLEncoding

// issuer is a test identity provider: keys, a JWKS endpoint, signed tokens.
type issuer struct {
	mu      sync.Mutex
	keys    map[string]crypto.Signer // by kid
	fetches int
	srv     *httptest.Server
}

func newIssuer(t *testing.T) *issuer {
	is := &issuer{keys: map[string]crypto.Signer{}}
	is.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		is.mu.Lock()
		defer is.mu.Unlock()
		is.fetches++
		var set []map[string]any
		for kid, k := range is.keys {
			set = append(set, jwkOf(kid, k.Public()))
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": set})
	}))
	t.Cleanup(is.srv.Close)
	return is
}

func (is *issuer) add(kid string, k crypto.Signer) {
	is.mu.Lock()
	defer is.mu.Unlock()
	is.keys[kid] = k
}

func jwkOf(kid string, pub crypto.PublicKey) map[string]any {
	m := map[string]any{"kid": kid, "use": "sig"}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		m["kty"], m["n"], m["e"] = "RSA", b64.EncodeToString(k.N.Bytes()), b64.EncodeToString(big.NewInt(int64(k.E)).Bytes())
	case *ecdsa.PublicKey:
		m["kty"], m["crv"] = "EC", "P-256"
		m["x"], m["y"] = b64.EncodeToString(k.X.FillBytes(make([]byte, 32))), b64.EncodeToString(k.Y.FillBytes(make([]byte, 32)))
	case ed25519.PublicKey:
		m["kty"], m["crv"], m["x"] = "OKP", "Ed25519", b64.EncodeToString(k)
	}
	return m
}

// sign makes a JWT with these claims, signed by key (alg from its kind).
func sign(t *testing.T, kid string, key crypto.Signer, claims map[string]any) string {
	t.Helper()
	alg := map[string]string{"*rsa.PrivateKey": "RS256", "*ecdsa.PrivateKey": "ES256", "ed25519.PrivateKey": "EdDSA"}[typeName(key)]
	head, _ := json.Marshal(map[string]any{"alg": alg, "kid": kid, "typ": "JWT"})
	body, _ := json.Marshal(claims)
	signed := b64.EncodeToString(head) + "." + b64.EncodeToString(body)
	var sig []byte
	switch k := key.(type) {
	case *rsa.PrivateKey:
		d := sha256.Sum256([]byte(signed))
		sig, _ = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d[:])
	case *ecdsa.PrivateKey:
		d := sha256.Sum256([]byte(signed))
		r, s, _ := ecdsa.Sign(rand.Reader, k, d[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, []byte(signed))
	}
	return signed + "." + b64.EncodeToString(sig)
}

func typeName(k any) string {
	switch k.(type) {
	case *rsa.PrivateKey:
		return "*rsa.PrivateKey"
	case *ecdsa.PrivateKey:
		return "*ecdsa.PrivateKey"
	case ed25519.PrivateKey:
		return "ed25519.PrivateKey"
	}
	return ""
}

func TestVerify(t *testing.T) {
	is := newIssuer(t)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, edk, _ := ed25519.GenerateKey(rand.Reader)
	is.add("r", rk)
	is.add("e", ek)
	is.add("d", edk)
	cfg, err := Parse([]byte(`{"version": 1, "header": "Cf-Access-Jwt-Assertion", "issuer": "https://team.example",
		"audience": ["app-1", "app-2"], "jwks_url": "` + is.srv.URL + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifier(cfg)
	now := time.Now()
	good := func() map[string]any {
		return map[string]any{"iss": "https://team.example", "aud": []string{"app-2"}, "sub": "u-1",
			"email": "alice@example.com", "groups": []string{"eng", "ops"},
			"exp": now.Add(time.Hour).Unix(), "nbf": now.Add(-time.Minute).Unix()}
	}
	ctx := context.Background()
	for kid, k := range map[string]crypto.Signer{"r": rk, "e": ek, "d": edk} {
		id, err := v.Verify(ctx, sign(t, kid, k, good()), now)
		if err != nil || id.Email != "alice@example.com" || id.Subject != "u-1" || len(id.Groups) != 2 {
			t.Fatalf("%s: %+v %v", kid, id, err)
		}
	}
	with := func(name string, val any) map[string]any {
		c := good()
		if val == nil {
			delete(c, name)
		} else {
			c[name] = val
		}
		return c
	}
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tampered := sign(t, "e", ek, good())
	parts := strings.Split(tampered, ".")
	evil, _ := json.Marshal(with("email", "mallory@example.com"))
	tampered = parts[0] + "." + b64.EncodeToString(evil) + "." + parts[2]
	none := b64.EncodeToString([]byte(`{"alg":"none"}`)) + "." + b64.EncodeToString(evil) + "."
	hs := b64.EncodeToString([]byte(`{"alg":"HS256","kid":"r"}`)) + "." + b64.EncodeToString(evil) + ".c2ln"
	cases := []struct {
		name, token, want string
	}{
		{"wrong issuer", sign(t, "r", rk, with("iss", "https://evil.example")), "issued by"},
		{"wrong audience", sign(t, "r", rk, with("aud", "app-3")), "not this server"},
		{"no audience", sign(t, "r", rk, with("aud", nil)), "not this server"},
		{"expired", sign(t, "r", rk, with("exp", now.Add(-2*time.Minute).Unix())), "expired"},
		{"no expiry", sign(t, "r", rk, with("exp", nil)), "no expiry"},
		{"not yet", sign(t, "r", rk, with("nbf", now.Add(5*time.Minute).Unix())), "isn't valid until"},
		{"tampered", tampered, "doesn't verify"},
		{"another key, same kid", sign(t, "e", otherKey, good()), "doesn't verify"},
		{"alg none", none, "isn't accepted"},
		{"HMAC", hs, "isn't accepted"},
		{"garbage", "abc", "not a signed JWT"},
		{"unverified email, no subject", sign(t, "r", rk, with("sub", nil)), ""},
	}
	cases[len(cases)-1].token = sign(t, "r", rk, func() map[string]any {
		c := with("sub", nil)
		c["email_verified"] = false
		return c
	}())
	cases[len(cases)-1].want = "names no one"
	for _, c := range cases {
		if _, err := v.Verify(ctx, c.token, now); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	// Within the clock skew.
	if _, err := v.Verify(ctx, sign(t, "r", rk, with("exp", now.Add(-30*time.Second).Unix())), now); err != nil {
		t.Errorf("within the skew: %v", err)
	}

	// A new key (rotation) is fetched when a token names it, but not more
	// than every refetchAfter.
	before := is.fetches
	nk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	is.add("n", nk)
	if _, err := v.Verify(ctx, sign(t, "n", nk, good()), now.Add(time.Second)); err == nil {
		t.Error("a new key fetched before refetchAfter")
	}
	if _, err := v.Verify(ctx, sign(t, "n", nk, good()), now.Add(refetchAfter+time.Second)); err != nil {
		t.Errorf("rotated key: %v", err)
	}
	if is.fetches != before+1 {
		t.Errorf("%d fetches, want 1", is.fetches-before)
	}
	if _, err := v.Verify(ctx, sign(t, "x", nk, good()), now.Add(refetchAfter+2*time.Second)); err == nil || !strings.Contains(err.Error(), "no key") {
		t.Errorf("unknown kid: %v", err)
	}
}

func TestToken(t *testing.T) {
	v := NewVerifier(&Config{Header: "Authorization"})
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer abc.def.ghi")
	if v.Token(r) != "abc.def.ghi" {
		t.Error("bearer")
	}
	r.Header.Set("Authorization", "Basic xyz")
	if v.Token(r) != "" {
		t.Error("basic")
	}
	v = NewVerifier(&Config{Header: "X-Pomerium-Jwt-Assertion"})
	r.Header.Set("X-Pomerium-Jwt-Assertion", "a.b.c")
	if v.Token(r) != "a.b.c" {
		t.Error("header")
	}
}

func TestParse(t *testing.T) {
	c, err := Parse([]byte(`{"version": 1, "cloudflare_team": "acme", "audience": "aud-tag", /* hi */}`))
	if err != nil || c.Header != "Cf-Access-Jwt-Assertion" || c.Issuer != "https://acme.cloudflareaccess.com" ||
		c.JWKSURL != "https://acme.cloudflareaccess.com/cdn-cgi/access/certs" || c.Audience[0] != "aud-tag" {
		t.Fatalf("cloudflare: %+v %v", c, err)
	}
	c, err = Parse([]byte(`{"version": 1, "pomerium": "atlantis.example.com"}`))
	if err != nil || c.Header != "X-Pomerium-Jwt-Assertion" || c.Issuer != "atlantis.example.com" ||
		c.Audience[0] != "atlantis.example.com" || c.JWKSURL != "https://atlantis.example.com/.well-known/pomerium/jwks.json" {
		t.Fatalf("pomerium: %+v %v", c, err)
	}
	c, err = Parse([]byte(`{"version": 1, "header": "Authorization", "issuer": "https://accounts.google.com", "audience": "client-id"}`))
	if err != nil || c.JWKSURL != "" || c.EmailClaim != "email" {
		t.Fatalf("oidc: %+v %v", c, err)
	}
	for _, bad := range []string{
		`{"version": 2, "cloudflare_team": "a", "audience": "x"}`,
		`{"version": 1, "cloudflare_team": "a"}`,
		`{"version": 1, "cloudflare_team": "a", "pomerium": "b", "audience": "x"}`,
		`{"version": 1, "header": "X", "issuer": "corp", "audience": "x"}`,
		`{"version": 1, "header": "X", "issuer": "https://i", "audience": "x", "jwks_url": "http://keys.example/"}`,
		`{"version": 1, "cloudflare_team": "a", "audience": "x", "typo": 1}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestParseOIDC(t *testing.T) {
	c, err := ParseOIDC([]byte(`{"version": 1, "issuers": [{"issuer": "https://accounts.google.com", "client_id": "a",
		"client_secret": "s"}, {"issuer": "https://login.microsoftonline.com/t/v2.0", "client_id": "b", "scopes": ["openid"],
		"email_claim": "preferred_username"}]}`))
	if err != nil || len(c.Issuers) != 2 || len(c.Issuers[0].Scopes) != 3 || c.Issuers[1].Config().EmailClaim != "preferred_username" ||
		c.Issuers[0].Config().Audience[0] != "a" || c.Issuers[0].Config().Header != "Authorization" {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []string{
		`{"version": 1, "issuers": []}`,
		`{"version": 1, "issuers": [{"issuer": "http://idp.example", "client_id": "a"}]}`,
		`{"version": 1, "issuers": [{"issuer": "https://idp.example"}]}`,
		`{"version": 1, "issuers": [{"issuer": "https://i", "client_id": "a"}, {"issuer": "https://i", "client_id": "b"}]}`,
		`{"version": 1, "issuers": [{"issuer": "https://i", "client_id": "a", "secret": "x"}]}`,
	} {
		if _, err := ParseOIDC([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if !LooksLikeJWT("eyJh.eyJi.c2ln") || LooksLikeJWT("abcDEF_ghi") || UnverifiedIssuer("eyJh."+b64.EncodeToString([]byte(`{"iss":"x"}`))+".s") != "x" {
		t.Error("JWT helpers")
	}
}
