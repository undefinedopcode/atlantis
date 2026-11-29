package server

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOIDCSignIn(t *testing.T) {
	dir := t.TempDir()
	cfgPath, accountsPath := filepath.Join(dir, "oidc.jsonc"), filepath.Join(dir, "accounts.jsonc")
	is := newTestIssuer(t)
	srv, url := startWith(t, Options{OIDCConfigPath: cfgPath, AccountsPath: accountsPath})
	base := "http" + strings.TrimPrefix(url, "ws")
	const iss = "https://idp.example"
	info := func() (int, map[string]any) {
		resp, err := http.Get(base + "/api/auth/oidc")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	if st, m := info(); st != 404 || m["code"] != "authentication_unavailable" {
		t.Fatalf("unconfigured: %d %v", st, m)
	}
	os.WriteFile(cfgPath, []byte(`{"version": 1, "issuers": [{"issuer": "`+iss+`", "client_id": "app",
		"client_secret": "not-secret", "jwks_url": "`+is.url+`"}]}`), 0o600)
	if err := srv.LoadOIDCConfig(); err != nil {
		t.Fatal(err)
	}
	st, m := info()
	issuers, _ := m["issuers"].([]any)
	if st != 200 || len(issuers) != 1 || issuers[0].(map[string]any)["client_id"] != "app" ||
		issuers[0].(map[string]any)["client_secret"] != "not-secret" || len(issuers[0].(map[string]any)["scopes"].([]any)) != 3 {
		t.Fatalf("info: %d %v", st, m)
	}

	writeAccounts(t, accountsPath, `{"version": 1, "accounts": {"`+self().Name+`": {"principals": ["oidc:alice@example.com"]}}}`)
	if err := srv.LoadAccounts(); err != nil {
		t.Fatal(err)
	}
	// Anonymous: refused, and told OIDC might help.
	if st, m := refusedDial(t, url+"/api/control", controlProtocol); st != 403 || m["code"] != "account_not_listed" ||
		len(m["methods"].([]any)) != 1 || m["methods"].([]any)[0] != "oidc" {
		t.Fatalf("anonymous: %d %v", st, m)
	}
	alice, err := connectWith(t, url, is.token(iss, "alice@example.com"))
	if err != nil {
		t.Fatalf("alice: %v", err)
	}
	if p := alice.must("server.whoami", map[string]any{})["principal"].(map[string]any); p["kind"] != "oidc" ||
		p["email"] != "alice@example.com" || p["issuer"] != iss {
		t.Fatalf("whoami: %v", p)
	}
	for _, c := range []struct{ name, token, want string }{
		{"expired", is.tokenFor(iss, "app", "alice@example.com", -5*time.Minute), "authentication_expired"},
		{"another app's", is.tokenFor(iss, "other-app", "alice@example.com", time.Hour), "authentication_failed"},
		{"another issuer", is.token("https://evil.example", "alice@example.com"), "authentication_failed"},
		{"forged", newTestIssuer(t).token(iss, "alice@example.com"), "authentication_failed"},
		{"not listed", is.token(iss, "bob@example.com"), "account_not_listed"},
	} {
		if _, err := connectWith(t, url, c.token); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %s", c.name, err, c.want)
		}
	}
	// Never over plain http from afar.
	req := httptest.NewRequest("GET", "/api/control", nil)
	req.RemoteAddr = "203.0.113.5:4000"
	req.Header.Set("Authorization", "Bearer "+is.token(iss, "alice@example.com"))
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "insecure_transport") {
		t.Fatalf("plain http from afar: %d %s", w.Code, w.Body)
	}
	// Over TLS from afar, a caller the transport refuses is told to sign in.
	req = httptest.NewRequest("GET", "/api/control", nil)
	req.RemoteAddr, req.TLS = "203.0.113.5:4000", &tls.ConnectionState{}
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != 401 || !strings.Contains(w.Body.String(), `"methods":["oidc"]`) {
		t.Fatalf("over TLS from afar: %d %s", w.Code, w.Body)
	}

	// The issuer taken out: alice's connection closes.
	os.WriteFile(cfgPath, []byte(`{"version": 1, "issuers": [{"issuer": "https://other.example", "client_id": "app"}]}`), 0o600)
	if err := srv.LoadOIDCConfig(); err != nil {
		t.Fatal(err)
	}
	if !alice.closed() {
		t.Fatal("alice still connected after the issuer was taken out")
	}
	// A configuration that fails to load keeps the one in force.
	os.WriteFile(cfgPath, []byte(`{"version": 1, "issuers": []}`), 0o600)
	if err := srv.LoadOIDCConfig(); err == nil || srv.OIDCIssuers()[0] != "https://other.example" {
		t.Fatalf("bad configuration: %v %v", err, srv.OIDCIssuers())
	}
}
