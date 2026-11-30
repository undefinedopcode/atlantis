package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseAuthHeaders(t *testing.T) {
	h, err := ParseAuthHeaders("cf-access-token: abc.def\n\nX-Extra:  1 \n")
	if err != nil || h.Get("Cf-Access-Token") != "abc.def" || h.Get("X-Extra") != "1" {
		t.Fatalf("%v %v", h, err)
	}
	if h, err := ParseAuthHeaders("eyJ.payload.sig\n"); err != nil || h.Get("Authorization") != "Bearer eyJ.payload.sig" {
		t.Fatalf("bare token: %v %v", h, err)
	}
	for _, bad := range []string{"", "\n\n", "Successfully fetched your token: x", "X-Empty:"} {
		if _, err := ParseAuthHeaders(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestRunAuthCommand(t *testing.T) {
	h, err := RunAuthCommand(context.Background(), `echo "x-for: $ATLANTIS_SERVER"`, "https://h:1")
	if err != nil || h.Get("X-For") != "https://h:1" {
		t.Fatalf("%v %v", h, err)
	}
	if _, err := RunAuthCommand(context.Background(), `echo "not logged in" >&2; exit 3`, "x"); err == nil ||
		!strings.Contains(err.Error(), "not logged in") {
		t.Fatalf("failing: %v", err)
	}
}

// A proxy's sign-in redirect is explained, not "no server".
func TestProxyRefusal(t *testing.T) {
	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>sign in</html>")) }))
	defer login.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cf-Access-Token") == "ok" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		http.Redirect(w, r, login.URL+"/cdn-cgi/access/login", http.StatusFound)
	}))
	defer proxy.Close()
	ep, _ := ParseEndpoint(proxy.URL, "")
	t.Setenv(AuthCommandEnv, "")
	if _, err := Dial(context.Background(), ep, Options{}); err == nil || !strings.Contains(err.Error(), "sign-in page") ||
		!strings.Contains(err.Error(), "/cdn-cgi/access/login") || !strings.Contains(err.Error(), AuthCommandEnv) {
		t.Fatalf("redirect: %v", err)
	}
	t.Setenv(AuthCommandEnv, "echo 'cf-access-token: wrong'")
	if _, err := Dial(context.Background(), ep, Options{}); err == nil || !strings.Contains(err.Error(), "didn't take") {
		t.Fatalf("wrong token: %v", err)
	}
	t.Setenv(AuthCommandEnv, "echo 'cf-access-token: ok'")
	if _, err := Dial(context.Background(), ep, Options{}); err == nil || strings.Contains(err.Error(), "sign-in page") {
		t.Fatalf("let through: %v", err)
	}
}
