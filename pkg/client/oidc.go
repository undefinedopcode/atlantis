package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// OIDC sign-in, as PuddleJumper does it: the server names the identity
// providers it takes ID tokens from (GET /api/auth/oidc), and the client
// signs in to one in the browser, with PKCE and a loopback redirect
// (RFC 8252), or renews without it with a refresh token from before. The
// ID token goes on connections as Authorization: Bearer.

// OIDCOptions are how SignInOIDC signs in.
type OIDCOptions struct {
	// HTTPClient asks the server (its certificate may be one trusted by
	// hand); the identity provider is asked with http.DefaultClient.
	HTTPClient *http.Client
	// Open shows the sign-in page (in the browser); nil prints the address
	// on stderr.
	Open func(url string) error
	// Issuer and RefreshToken are an earlier sign-in's: renewed with,
	// without the browser, if the issuer is still the server's.
	Issuer, RefreshToken string
	// Timeout is for the sign-in in the browser (0: five minutes).
	Timeout time.Duration
}

// OIDCSignIn is a sign-in with an identity provider.
type OIDCSignIn struct {
	IDToken      string    // what a connection carries
	RefreshToken string    // to renew with (kept, it may outlive the run)
	Issuer       string    // the provider's
	Who          string    // the token's email, preferred_username or sub
	Expires      time.Time // when the ID token runs out
	Renewed      bool      // with the refresh token, not the browser
}

// oidcIssuer is one of the server's providers.
type oidcIssuer struct {
	Issuer       string   `json:"issuer"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	Scopes       []string `json:"scopes"`
}

// SignInOIDC signs in to the server's (first) identity provider.
func SignInOIDC(ctx context.Context, ep Endpoint, o OIDCOptions) (*OIDCSignIn, error) {
	base, err := httpBase(ep)
	if err != nil {
		return nil, err
	}
	hc := o.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	var info struct {
		Issuers []oidcIssuer `json:"issuers"`
	}
	if status, err := getJSON(ctx, hc, base+"/api/auth/oidc", &info); err != nil {
		return nil, fmt.Errorf("asking the server whom to sign in with: %w", err)
	} else if status != http.StatusOK || len(info.Issuers) == 0 {
		return nil, fmt.Errorf("the server names no identity provider (HTTP %d)", status)
	}
	is := info.Issuers[0]
	if len(is.Scopes) == 0 {
		is.Scopes = []string{"openid", "email", "profile"}
	}
	if is.ClientID == "" || (!strings.HasPrefix(is.Issuer, "https://") && !loopbackURL(is.Issuer)) {
		return nil, fmt.Errorf("the server's identity provider %s isn't an https issuer with a client ID", is.Issuer)
	}
	var disc struct {
		Authorize string `json:"authorization_endpoint"`
		Token     string `json:"token_endpoint"`
	}
	well := strings.TrimSuffix(is.Issuer, "/") + "/.well-known/openid-configuration"
	if status, err := getJSON(ctx, http.DefaultClient, well, &disc); err != nil {
		return nil, fmt.Errorf("%s's OpenID configuration: %w", is.Issuer, err)
	} else if status != http.StatusOK || disc.Authorize == "" || disc.Token == "" {
		return nil, fmt.Errorf("%s's OpenID configuration: HTTP %d", is.Issuer, status)
	}
	// Renewed without the browser, if it can be.
	if o.RefreshToken != "" && o.Issuer == is.Issuer {
		in, err := exchange(ctx, disc.Token, is, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {o.RefreshToken}})
		if err == nil {
			if in.RefreshToken == "" {
				in.RefreshToken = o.RefreshToken // still good
			}
			in.Renewed = true
			return in, nil
		}
		// No good now: the browser, then.
	}
	return browse(ctx, o, is, disc.Authorize, disc.Token)
}

// browse signs in in the browser, the code coming back to a loopback port.
func browse(ctx context.Context, o OIDCOptions, is oidcIssuer, authorize, token string) (*OIDCSignIn, error) {
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("no loopback port for the sign-in to come back to: %w", err)
	}
	defer l.Close()
	redirect := fmt.Sprintf("http://127.0.0.1:%d/callback", l.Addr().(*net.TCPAddr).Port)
	verifier, state := randomURLSafe(48), randomURLSafe(16)
	sum := sha256.Sum256([]byte(verifier))
	u, err := url.Parse(authorize)
	if err != nil {
		return nil, fmt.Errorf("the authorization endpoint: %w", err)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", is.ClientID)
	q.Set("redirect_uri", redirect)
	q.Set("scope", strings.Join(is.Scopes, " "))
	q.Set("state", state)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()

	type result struct {
		code string
		err  error
	}
	got := make(chan result, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := func(status int, text string) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(status)
			fmt.Fprintf(w, `<!doctype html><meta charset=utf-8><title>Signing in</title><body style="font: 16px system-ui; margin: 3em"><p>%s</p></body>`,
				html.EscapeString(text))
		}
		if r.Method != http.MethodGet || r.URL.Path != "/callback" {
			answer(http.StatusNotFound, "Nothing here.")
			return
		}
		q := r.URL.Query()
		if q.Get("state") != state {
			answer(http.StatusBadRequest, "This sign-in wasn't started here.")
			return // someone else's: ours is waited for
		}
		if e := q.Get("error"); e != "" {
			why := q.Get("error_description")
			if why == "" {
				why = e
			}
			answer(http.StatusOK, "Not signed in: "+why)
			select {
			case got <- result{err: fmt.Errorf("the identity provider said: %s", why)}:
			default:
			}
			return
		}
		answer(http.StatusOK, "Signed in. You can close this tab.")
		select {
		case got <- result{code: q.Get("code")}:
		default:
		}
	})}
	go srv.Serve(l)
	defer srv.Close()

	open := o.Open
	if open == nil {
		open = func(u string) error { _, err := fmt.Fprintf(os.Stderr, "Sign in at: %s\n", u); return err }
	}
	if err := open(u.String()); err != nil {
		return nil, fmt.Errorf("couldn't open the browser to sign in at %s: %w", u, err)
	}
	var res result
	select {
	case res = <-got:
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("the sign-in in the browser took longer than %v", timeout)
		}
		return nil, ctx.Err()
	}
	if res.err != nil {
		return nil, res.err
	}
	return exchange(ctx, token, is, url.Values{"grant_type": {"authorization_code"}, "code": {res.code},
		"redirect_uri": {redirect}, "code_verifier": {verifier}})
}

// exchange gets tokens from the token endpoint.
func exchange(ctx context.Context, endpoint string, is oidcIssuer, form url.Values) (*OIDCSignIn, error) {
	form.Set("client_id", is.ClientID)
	if is.ClientSecret != "" {
		form.Set("client_secret", is.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the identity provider: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
		Error        string `json:"error"`
		Description  string `json:"error_description"`
	}
	json.Unmarshal(data, &out)
	if resp.StatusCode != http.StatusOK {
		why := out.Description
		if why == "" {
			why = out.Error
		}
		if why == "" {
			why = strings.Join(strings.Fields(string(data[:min(len(data), 120)])), " ")
		}
		return nil, fmt.Errorf("the identity provider refused the sign-in: %s", why)
	}
	if out.IDToken == "" {
		return nil, errors.New("the identity provider gave no ID token")
	}
	in := &OIDCSignIn{IDToken: out.IDToken, RefreshToken: out.RefreshToken, Issuer: is.Issuer}
	claims := jwtClaims(out.IDToken)
	if exp, ok := claims["exp"].(float64); ok && exp > 0 {
		in.Expires = time.Unix(int64(exp), 0)
	} else {
		life := out.ExpiresIn
		if life <= 0 {
			life = 3600
		}
		in.Expires = time.Now().Add(time.Duration(life) * time.Second)
	}
	for _, k := range []string{"email", "preferred_username", "sub"} {
		if s, _ := claims[k].(string); s != "" {
			in.Who = s
			break
		}
	}
	return in, nil
}

// jwtClaims are a JWT's claims, unverified (the server checks the token;
// this is only to know whom it names and when it ends).
func jwtClaims(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil
	}
	var m map[string]any
	json.Unmarshal(b, &m)
	return m
}

func getJSON(ctx context.Context, c *http.Client, u string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

func randomURLSafe(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// loopbackURL: an http address on this machine (a test's provider).
func loopbackURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
