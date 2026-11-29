// Package proxyauth verifies the identity an identity-aware proxy (Cloudflare
// Access, Pomerium, oauth2-proxy) puts on the requests it lets through: a
// JWT, signed by the proxy or by the identity provider, in a header. The
// proxy did the sign-in (SSO); atlantis checks the signature against the
// issuer's published keys (JWKS), and the issuer, audience and times.
//
// The configuration is a JSONC file, by default
// $XDG_CONFIG_HOME/rex/auth-proxy.jsonc:
//
//	{
//	  "version": 1,
//	  "cloudflare_team": "example",           // or "pomerium": "atlantis.example.com",
//	  "audience": "4714c1358e65fe4b408ad6d4…", //   or header, issuer, jwks_url by hand
//	}
package proxyauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tailscale/hujson"
)

// ErrExpired is a token past its expiry: the client should get a new one.
var ErrExpired = errors.New("token expired")

// ClockSkew is how far the proxy's clock and this one may disagree.
const ClockSkew = time.Minute

// Config says which proxy to trust, and how to read who it let through.
type Config struct {
	Version int `json:"version"`
	// Shortcuts that fill in Header, Issuer and JWKSURL.
	CloudflareTeam string `json:"cloudflare_team,omitempty"` // TEAM.cloudflareaccess.com
	Pomerium       string `json:"pomerium,omitempty"`        // the route's domain (also its audience)
	// The header carrying the JWT. "Authorization" takes a Bearer token (as
	// oauth2-proxy's --pass-authorization-header passes the ID token).
	Header string `json:"header,omitempty"`
	// The token's iss, exactly; and the audiences, one of which its aud must
	// name (Cloudflare: the application's AUD tag; oauth2-proxy: the client
	// ID).
	Issuer   string    `json:"issuer,omitempty"`
	Audience audiences `json:"audience,omitempty"`
	// The issuer's public keys; empty: from its OpenID discovery document
	// (ISSUER/.well-known/openid-configuration).
	JWKSURL string `json:"jwks_url,omitempty"`
	// The claims naming the user's email address and groups.
	EmailClaim  string `json:"email_claim,omitempty"`
	GroupsClaim string `json:"groups_claim,omitempty"`
}

// audiences is a string or a list of them.
type audiences []string

func (a *audiences) UnmarshalJSON(data []byte) error {
	var one string
	if json.Unmarshal(data, &one) == nil {
		*a = audiences{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return errors.New("audience: a string or a list of strings")
	}
	*a = many
	return nil
}

// Load reads a configuration file. ok is false when there is none.
func Load(path string) (cfg *Config, ok bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	cfg, err = Parse(data)
	if err != nil {
		return nil, true, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, true, nil
}

// Parse reads a configuration, fills in what its shortcuts imply, and
// checks it.
func Parse(data []byte) (*Config, error) {
	std, err := hujson.Standardize(data)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(std)))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	if c.Version != 1 {
		return nil, fmt.Errorf("version %d: only version 1 is understood", c.Version)
	}
	switch {
	case c.CloudflareTeam != "" && c.Pomerium != "":
		return nil, errors.New("cloudflare_team and pomerium: one proxy, please")
	case c.CloudflareTeam != "":
		team := "https://" + strings.TrimSuffix(c.CloudflareTeam, ".cloudflareaccess.com") + ".cloudflareaccess.com"
		c.Header = or(c.Header, "Cf-Access-Jwt-Assertion")
		c.Issuer = or(c.Issuer, team)
		c.JWKSURL = or(c.JWKSURL, team+"/cdn-cgi/access/certs")
	case c.Pomerium != "":
		c.Header = or(c.Header, "X-Pomerium-Jwt-Assertion")
		c.Issuer = or(c.Issuer, c.Pomerium)
		c.JWKSURL = or(c.JWKSURL, "https://"+c.Pomerium+"/.well-known/pomerium/jwks.json")
		if len(c.Audience) == 0 {
			c.Audience = audiences{c.Pomerium}
		}
	}
	c.EmailClaim = or(c.EmailClaim, "email")
	c.GroupsClaim = or(c.GroupsClaim, "groups")
	switch {
	case c.Header == "":
		return nil, errors.New("header: which header carries the token")
	case c.Issuer == "":
		return nil, errors.New("issuer: whose tokens to accept")
	case len(c.Audience) == 0 || slices.Contains(c.Audience, ""):
		return nil, errors.New("audience: which application the tokens must be for")
	case c.JWKSURL == "" && !strings.HasPrefix(c.Issuer, "https://"):
		return nil, errors.New("jwks_url: where the issuer's keys are (an https issuer is asked)")
	case c.JWKSURL != "" && !strings.HasPrefix(c.JWKSURL, "https://") && !loopbackURL(c.JWKSURL):
		return nil, errors.New("jwks_url: keys are fetched over https")
	}
	return &c, nil
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// loopbackURL: http to this machine (a proxy's local key endpoint, tests).
func loopbackURL(u string) bool {
	for _, p := range []string{"http://127.0.0.1:", "http://localhost:", "http://[::1]:"} {
		if strings.HasPrefix(u, p) {
			return true
		}
	}
	return false
}

// Identity is who a token says the caller is.
type Identity struct {
	Issuer  string
	Subject string
	Email   string
	Groups  []string
	Expires time.Time
}

// Verifier checks tokens against a configuration, fetching (and caching)
// the issuer's keys.
type Verifier struct {
	Config *Config
	Client *http.Client // nil: one with a 10s timeout

	mu      sync.Mutex
	keys    []jwk
	fetched time.Time // when the keys were last fetched (or tried)
	lastErr error
}

// NewVerifier verifies tokens as cfg says.
func NewVerifier(cfg *Config) *Verifier { return &Verifier{Config: cfg} }

const (
	keysFresh    = time.Hour        // fetched again after this
	refetchAfter = 30 * time.Second // the least time between fetches (an unknown kid)
)

// Token is the token a request carries, as the configuration says ("" if
// none).
func (v *Verifier) Token(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get(v.Config.Header))
	if strings.EqualFold(v.Config.Header, "Authorization") {
		scheme, token, ok := strings.Cut(h, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") {
			return ""
		}
		return strings.TrimSpace(token)
	}
	return h
}

// Verify checks a token and says who it names.
func (v *Verifier) Verify(ctx context.Context, token string, now time.Time) (Identity, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Identity{}, errors.New("not a signed JWT")
	}
	var head struct {
		Alg  string   `json:"alg"`
		Kid  string   `json:"kid"`
		Crit []string `json:"crit"`
	}
	if err := decodePart(parts[0], &head); err != nil {
		return Identity{}, fmt.Errorf("token header: %w", err)
	}
	if len(head.Crit) > 0 {
		return Identity{}, fmt.Errorf("token header: unsupported critical parameters %v", head.Crit)
	}
	alg, ok := algorithms[head.Alg]
	if !ok {
		return Identity{}, fmt.Errorf("token algorithm %q isn't accepted", head.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Identity{}, errors.New("token signature: bad encoding")
	}
	signed := []byte(parts[0] + "." + parts[1])
	keys, err := v.keysFor(ctx, head.Kid, now)
	if err != nil {
		return Identity{}, err
	}
	verified := false
	for _, k := range keys {
		if k.alg != "" && k.alg != head.Alg {
			continue
		}
		if alg.verify(k.key, signed, sig) {
			verified = true
			break
		}
	}
	if !verified {
		return Identity{}, errors.New("token signature doesn't verify with the issuer's keys")
	}
	var claims map[string]any
	if err := decodePart(parts[1], &claims); err != nil {
		return Identity{}, fmt.Errorf("token claims: %w", err)
	}
	return v.check(claims, now)
}

// check checks verified claims.
func (v *Verifier) check(claims map[string]any, now time.Time) (Identity, error) {
	c := v.Config
	if iss, _ := claims["iss"].(string); iss != c.Issuer {
		return Identity{}, fmt.Errorf("token issued by %q, not %q", iss, c.Issuer)
	}
	var aud []string
	switch a := claims["aud"].(type) {
	case string:
		aud = []string{a}
	case []any:
		for _, x := range a {
			if s, ok := x.(string); ok {
				aud = append(aud, s)
			}
		}
	}
	if !slices.ContainsFunc(aud, func(a string) bool { return slices.Contains(c.Audience, a) }) {
		return Identity{}, fmt.Errorf("token is for %v, not this server", aud)
	}
	exp, ok := numeric(claims["exp"])
	if !ok {
		return Identity{}, errors.New("token has no expiry")
	}
	if now.After(exp.Add(ClockSkew)) {
		return Identity{}, fmt.Errorf("%w at %s", ErrExpired, exp.UTC().Format(time.RFC3339))
	}
	if nbf, ok := numeric(claims["nbf"]); ok && now.Add(ClockSkew).Before(nbf) {
		return Identity{}, fmt.Errorf("token isn't valid until %s", nbf.UTC().Format(time.RFC3339))
	}
	id := Identity{Issuer: c.Issuer, Expires: exp}
	id.Subject, _ = claims["sub"].(string)
	id.Email, _ = claims[c.EmailClaim].(string)
	if verified, ok := claims["email_verified"].(bool); ok && !verified {
		id.Email = "" // not theirs, as far as the issuer knows
	}
	switch g := claims[c.GroupsClaim].(type) {
	case []any:
		for _, x := range g {
			if s, ok := x.(string); ok && s != "" {
				id.Groups = append(id.Groups, s)
			}
		}
	case string:
		if g != "" {
			id.Groups = []string{g}
		}
	}
	if id.Subject == "" && id.Email == "" {
		return Identity{}, errors.New("token names no one (no sub or email)")
	}
	return id, nil
}

func numeric(v any) (time.Time, bool) {
	f, ok := v.(float64)
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}

func decodePart(part string, v any) error {
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(part, "="))
	if err != nil {
		return errors.New("bad encoding")
	}
	return json.Unmarshal(data, v)
}

// Prefetch fetches the issuer's keys, so the first caller doesn't wait.
func (v *Verifier) Prefetch(ctx context.Context) error {
	_, err := v.keysFor(ctx, "", time.Now())
	return err
}

// keysFor gives the keys a token with this kid may be signed with,
// fetching them when they're stale or the kid is new (not more than every
// refetchAfter).
func (v *Verifier) keysFor(ctx context.Context, kid string, now time.Time) ([]jwk, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	pick := func() []jwk {
		var out []jwk
		for _, k := range v.keys {
			if kid == "" || k.kid == "" || k.kid == kid {
				out = append(out, k)
			}
		}
		return out
	}
	stale := v.fetched.IsZero() || now.Sub(v.fetched) > keysFresh
	if !stale && (len(pick()) > 0 || now.Sub(v.fetched) < refetchAfter) {
		if len(pick()) == 0 {
			return nil, v.noKey(kid)
		}
		return pick(), nil
	}
	keys, err := v.fetch(ctx)
	v.fetched = now
	v.lastErr = err
	if err == nil {
		v.keys = keys
	} else if len(v.keys) == 0 {
		return nil, fmt.Errorf("the issuer's keys: %w", err)
	}
	if len(pick()) == 0 {
		return nil, v.noKey(kid)
	}
	return pick(), nil
}

func (v *Verifier) noKey(kid string) error {
	if v.lastErr != nil {
		return fmt.Errorf("no key %q (the issuer's keys: %v)", kid, v.lastErr)
	}
	return fmt.Errorf("the issuer has no key %q", kid)
}

func (v *Verifier) client() *http.Client {
	if v.Client != nil {
		return v.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (v *Verifier) getJSON(ctx context.Context, url string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := v.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	return nil
}

func (v *Verifier) fetch(ctx context.Context) ([]jwk, error) {
	url := v.Config.JWKSURL
	if url == "" {
		var disc struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := v.getJSON(ctx, strings.TrimSuffix(v.Config.Issuer, "/")+"/.well-known/openid-configuration", &disc); err != nil {
			return nil, err
		}
		if disc.Issuer != v.Config.Issuer {
			return nil, fmt.Errorf("the discovery document is for issuer %q", disc.Issuer)
		}
		if !strings.HasPrefix(disc.JWKSURI, "https://") && !(loopbackURL(v.Config.Issuer) && loopbackURL(disc.JWKSURI)) {
			return nil, fmt.Errorf("the discovery document's jwks_uri %q isn't https", disc.JWKSURI)
		}
		url = disc.JWKSURI
	}
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := v.getJSON(ctx, url, &set); err != nil {
		return nil, err
	}
	var keys []jwk
	for _, raw := range set.Keys {
		if k, ok := parseJWK(raw); ok {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s has no usable signing keys", url)
	}
	return keys, nil
}

// jwk is one of the issuer's public keys.
type jwk struct {
	kid string
	alg string // "" when the set doesn't say
	key crypto.PublicKey
}

func parseJWK(m map[string]any) (jwk, bool) {
	str := func(name string) string { s, _ := m[name].(string); return s }
	num := func(name string) *big.Int {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(str(name), "="))
		if err != nil || len(b) == 0 {
			return nil
		}
		return new(big.Int).SetBytes(b)
	}
	if use := str("use"); use != "" && use != "sig" {
		return jwk{}, false
	}
	k := jwk{kid: str("kid"), alg: str("alg")}
	switch str("kty") {
	case "RSA":
		n, e := num("n"), num("e")
		if n == nil || e == nil || !e.IsInt64() || n.BitLen() < 2048 {
			return jwk{}, false
		}
		k.key = &rsa.PublicKey{N: n, E: int(e.Int64())}
	case "EC":
		var curve elliptic.Curve
		switch str("crv") {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return jwk{}, false
		}
		x, y := num("x"), num("y")
		if x == nil || y == nil {
			return jwk{}, false
		}
		pub := &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
		if !curve.IsOnCurve(x, y) {
			return jwk{}, false
		}
		k.key = pub
	case "OKP":
		x, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(str("x"), "="))
		if str("crv") != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return jwk{}, false
		}
		k.key = ed25519.PublicKey(x)
	default:
		return jwk{}, false
	}
	return k, true
}

// algorithm verifies one JWS algorithm's signatures, with a key of its kind.
type algorithm struct {
	verify func(key crypto.PublicKey, signed, sig []byte) bool
}

func digest(h func() hash.Hash, data []byte) []byte {
	d := h()
	d.Write(data)
	return d.Sum(nil)
}

func rsaPKCS1(h crypto.Hash, nh func() hash.Hash) algorithm {
	return algorithm{func(key crypto.PublicKey, signed, sig []byte) bool {
		k, ok := key.(*rsa.PublicKey)
		return ok && rsa.VerifyPKCS1v15(k, h, digest(nh, signed), sig) == nil
	}}
}

func rsaPSS(h crypto.Hash, nh func() hash.Hash) algorithm {
	return algorithm{func(key crypto.PublicKey, signed, sig []byte) bool {
		k, ok := key.(*rsa.PublicKey)
		return ok && rsa.VerifyPSS(k, h, digest(nh, signed), sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	}}
}

func ecdsaJWS(curve elliptic.Curve, nh func() hash.Hash) algorithm {
	size := (curve.Params().BitSize + 7) / 8
	return algorithm{func(key crypto.PublicKey, signed, sig []byte) bool {
		k, ok := key.(*ecdsa.PublicKey)
		if !ok || k.Curve != curve || len(sig) != 2*size {
			return false
		}
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		return ecdsa.Verify(k, digest(nh, signed), r, s)
	}}
}

// algorithms are the JWS algorithms accepted: asymmetric ones only (never
// "none" or HMAC, whose key would be public here).
var algorithms = map[string]algorithm{
	"RS256": rsaPKCS1(crypto.SHA256, sha256.New),
	"RS384": rsaPKCS1(crypto.SHA384, sha512.New384),
	"RS512": rsaPKCS1(crypto.SHA512, sha512.New),
	"PS256": rsaPSS(crypto.SHA256, sha256.New),
	"PS384": rsaPSS(crypto.SHA384, sha512.New384),
	"PS512": rsaPSS(crypto.SHA512, sha512.New),
	"ES256": ecdsaJWS(elliptic.P256(), sha256.New),
	"ES384": ecdsaJWS(elliptic.P384(), sha512.New384),
	"ES512": ecdsaJWS(elliptic.P521(), sha512.New),
	"EdDSA": {func(key crypto.PublicKey, signed, sig []byte) bool {
		k, ok := key.(ed25519.PublicKey)
		return ok && ed25519.Verify(k, signed, sig)
	}},
}
