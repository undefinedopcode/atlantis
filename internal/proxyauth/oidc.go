package proxyauth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/tailscale/hujson"
)

// Native OIDC sign-in: a client signs in to an identity provider itself
// (authorization code and PKCE, in the browser) and sends the ID token it
// gets as Authorization: Bearer; atlantis checks it as it checks a proxy's
// token, against the issuer's keys, with the client ID as its audience.
// The configuration is a JSONC file, by default
// $XDG_CONFIG_HOME/rex/oidc.jsonc:
//
//	{
//	  "version": 1,
//	  "issuers": [{
//	    "issuer": "https://accounts.google.com",
//	    "client_id": "1234-abc.apps.googleusercontent.com",
//	    "client_secret": "GOCSPX-…",  // a desktop app's: not a secret, sent to clients
//	  }],
//	}

// OIDCConfig is the issuers whose ID tokens are taken.
type OIDCConfig struct {
	Version int          `json:"version"`
	Issuers []OIDCIssuer `json:"issuers"`
}

// OIDCIssuer is one identity provider, and the app registered with it.
type OIDCIssuer struct {
	Issuer   string `json:"issuer"`
	ClientID string `json:"client_id"`
	// A desktop app's client secret, where the provider insists on one
	// (Google): it is given to every client, so it is no secret.
	ClientSecret string   `json:"client_secret,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`    // default openid email profile
	Audiences    []string `json:"audiences,omitempty"` // also accepted, beside the client ID
	JWKSURL      string   `json:"jwks_url,omitempty"`
	EmailClaim   string   `json:"email_claim,omitempty"`
	GroupsClaim  string   `json:"groups_claim,omitempty"`
}

// DefaultScopes are asked for when an issuer names none.
var DefaultScopes = []string{"openid", "email", "profile"}

// LoadOIDC reads an OIDC configuration file; ok is false when there is
// none.
func LoadOIDC(path string) (cfg *OIDCConfig, ok bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	cfg, err = ParseOIDC(data)
	if err != nil {
		return nil, true, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, true, nil
}

// ParseOIDC reads and checks an OIDC configuration.
func ParseOIDC(data []byte) (*OIDCConfig, error) {
	std, err := hujson.Standardize(data)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(std)))
	dec.DisallowUnknownFields()
	var c OIDCConfig
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	if c.Version != 1 {
		return nil, fmt.Errorf("version %d: only version 1 is understood", c.Version)
	}
	if len(c.Issuers) == 0 {
		return nil, errors.New("issuers: none")
	}
	seen := map[string]bool{}
	for i := range c.Issuers {
		is := &c.Issuers[i]
		switch {
		case !strings.HasPrefix(is.Issuer, "https://") && !loopbackURL(is.Issuer):
			return nil, fmt.Errorf("issuer %q: an https URL", is.Issuer)
		case seen[is.Issuer]:
			return nil, fmt.Errorf("issuer %q: listed twice", is.Issuer)
		case is.ClientID == "":
			return nil, fmt.Errorf("issuer %q: client_id, the app registered with it", is.Issuer)
		case is.JWKSURL != "" && !strings.HasPrefix(is.JWKSURL, "https://") && !loopbackURL(is.JWKSURL):
			return nil, fmt.Errorf("issuer %q: jwks_url: keys are fetched over https", is.Issuer)
		}
		seen[is.Issuer] = true
		if len(is.Scopes) == 0 {
			is.Scopes = DefaultScopes
		}
	}
	return &c, nil
}

// Config is how tokens from this issuer are checked.
func (is OIDCIssuer) Config() *Config {
	return &Config{Version: 1, Header: "Authorization", Issuer: is.Issuer,
		Audience: append(audiences{is.ClientID}, is.Audiences...), JWKSURL: is.JWKSURL,
		EmailClaim: or(is.EmailClaim, "email"), GroupsClaim: or(is.GroupsClaim, "groups")}
}

// LooksLikeJWT says whether a bearer token is a JWT (three parts), not
// one of atlantis's own (an SSH sign-in's).
func LooksLikeJWT(token string) bool {
	return strings.Count(token, ".") == 2 && strings.HasPrefix(token, "eyJ")
}

// UnverifiedIssuer is the iss a token claims, to know whose keys to check
// it with ("" if it has none).
func UnverifiedIssuer(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return ""
	}
	var c struct {
		Iss string `json:"iss"`
	}
	json.Unmarshal(data, &c)
	return c.Iss
}
