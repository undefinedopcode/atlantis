// Package identity says who is calling: a Unix socket peer (by uid), or an
// anonymous TCP caller. Rex trusts callers by how they connect; nothing is
// sent in the protocol itself. Tickets and resume tokens are bound to the
// principal that got them.
//
// Settled rules (see docs/identity.md):
//   - Unix socket: the peer's uid must be the server's.
//   - Plain TCP is anonymous, and accepted only from loopback unless
//     --allow-anonymous. All anonymous callers share one identity.
//   - Tailscale: the account that enrolled the node only, unless the
//     server allows every tailnet member; tagged nodes count as other
//     accounts.
package identity

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"

	"golang.org/x/crypto/ssh"
)

// Principal is a caller.
type Principal struct {
	Kind  string   `json:"kind"`           // "unix", "anonymous", "tailscale", "ssh", "ssh-cert", "oidc"
	UID   int      `json:"uid,omitempty"`  // unix
	User  string   `json:"user,omitempty"` // tailscale: the user id
	Login string   `json:"login_name,omitempty"`
	Node  string   `json:"node,omitempty"`
	Tags  []string `json:"tags,omitempty"`
	// ssh: the key it signed in with (SHA256:…); Login is the key's comment.
	// ssh-cert: the certificate's key; Login is its key ID.
	Fingerprint string `json:"fingerprint,omitempty"`
	// ssh-cert: the certificate's principals, serial and CA (SHA256:…).
	CertPrincipals []string         `json:"cert_principals,omitempty"`
	Serial         uint64           `json:"serial,omitempty"`
	CA             string           `json:"ca,omitempty"`
	Cert           *ssh.Certificate `json:"-"` // ssh-cert: the certificate, to check again on reload
	// oidc: let in by an identity-aware proxy, as its signed token says:
	// User is the subject, Login the email address.
	Issuer string   `json:"issuer,omitempty"`
	Groups []string `json:"groups,omitempty"`
}

// Local is a caller on the Unix socket: the only one that may administer
// the server (Tailscale settings).
func (p Principal) Local() bool { return p.Kind == "unix" }

type principalKey struct{}

// With marks a request's context with a principal a listener already
// established (the tailnet's, from WhoIs).
func With(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// Key compares principals.
func (p Principal) Key() string {
	if p.Kind == "oidc" {
		return fmt.Sprintf("oidc:%s:%s:%s", p.Issuer, p.User, p.Login)
	}
	return fmt.Sprintf("%s:%d:%s:%s", p.Kind, p.UID, p.User, p.Fingerprint)
}

type connKey struct{}

// ConnContext stashes the connection so From can see its peer. Set it as an
// http.Server's ConnContext.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, c)
}

// Conn is the connection a request came on (ConnContext), or nil.
func Conn(r *http.Request) net.Conn {
	c, _ := r.Context().Value(connKey{}).(net.Conn)
	return c
}

// Policy decides who may connect.
type Policy struct {
	AllowAnonymous bool // TCP callers from beyond loopback
}

// From identifies a request's caller, or says why it is refused.
func (p Policy) From(r *http.Request) (Principal, error) {
	if pr, ok := r.Context().Value(principalKey{}).(Principal); ok {
		return pr, nil
	}
	c, _ := r.Context().Value(connKey{}).(net.Conn)
	if uc, ok := c.(*net.UnixConn); ok {
		uid, err := peerUID(uc)
		if err != nil {
			return Principal{}, fmt.Errorf("unix peer credentials: %w", err)
		}
		if uid != os.Getuid() {
			return Principal{}, fmt.Errorf("unix peer uid %d is not the server's", uid)
		}
		return Principal{Kind: "unix", UID: uid}, nil
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return Principal{}, err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		if !p.AllowAnonymous {
			return Principal{}, fmt.Errorf("anonymous callers are accepted only from loopback")
		}
	}
	return Principal{Kind: "anonymous"}, nil
}
