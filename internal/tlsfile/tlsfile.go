// Package tlsfile serves a TLS certificate and key from PEM files, taking
// up new ones when the files change (a renewal by certbot or step-ca, say)
// or when asked (SIGHUP). A failed reload keeps the certificate in use.
package tlsfile

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// How often a handshake looks at the files' modification times, at most.
var checkEvery = 10 * time.Second

// Expiring is how soon before a certificate's end it is warned about.
const Expiring = 14 * 24 * time.Hour

// Pair is a certificate and key, by their files.
type Pair struct {
	CertFile, KeyFile string
	Logf              func(format string, a ...any)

	mu      sync.Mutex
	cert    *tls.Certificate
	stamp   [2]time.Time // the files' modification times at the last load
	checked time.Time
}

// Load reads the files; it fails if they don't hold a certificate and the
// key that goes with it.
func Load(certFile, keyFile string, logf func(string, ...any)) (*Pair, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	p := &Pair{CertFile: certFile, KeyFile: keyFile, Logf: logf}
	if err := p.Reload(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Pair) stamps() [2]time.Time {
	var out [2]time.Time
	for i, f := range []string{p.CertFile, p.KeyFile} {
		if st, err := os.Stat(f); err == nil {
			out[i] = st.ModTime()
		}
	}
	return out
}

// Reload reads the files again. On failure the certificate in use stays.
func (p *Pair) Reload() error {
	stamp := p.stamps()
	cert, err := tls.LoadX509KeyPair(p.CertFile, p.KeyFile)
	if err != nil {
		return fmt.Errorf("TLS certificate %s, key %s: %w", p.CertFile, p.KeyFile, err)
	}
	if cert.Leaf == nil {
		if cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return fmt.Errorf("TLS certificate %s: %w", p.CertFile, err)
		}
	}
	p.mu.Lock()
	changed := p.cert == nil || !p.cert.Leaf.Equal(cert.Leaf)
	p.cert, p.stamp, p.checked = &cert, stamp, time.Now()
	p.mu.Unlock()
	if changed {
		p.Logf("TLS certificate %s", Describe(cert.Leaf))
	}
	p.warn(cert.Leaf, time.Now())
	return nil
}

func (p *Pair) warn(leaf *x509.Certificate, now time.Time) {
	switch left := leaf.NotAfter.Sub(now); {
	case left <= 0:
		p.Logf("TLS certificate %s has expired (%s)", p.CertFile, leaf.NotAfter.UTC().Format(time.RFC3339))
	case left < Expiring:
		p.Logf("TLS certificate %s expires in %s (%s)", p.CertFile, left.Round(time.Hour),
			leaf.NotAfter.UTC().Format(time.RFC3339))
	}
}

// Certificate is the certificate in use, reloaded first if the files have
// changed since (looked at every few seconds at most).
func (p *Pair) Certificate() *tls.Certificate {
	p.mu.Lock()
	due := time.Since(p.checked) >= checkEvery
	if due {
		p.checked = time.Now()
	}
	stamp, cert := p.stamp, p.cert
	p.mu.Unlock()
	if due && p.stamps() != stamp {
		if err := p.Reload(); err != nil {
			p.Logf("%v (keeping the certificate in use)", err)
		}
		p.mu.Lock()
		cert = p.cert
		p.mu.Unlock()
	}
	return cert
}

// Config is a server TLS configuration serving the pair: TLS 1.2 or later,
// HTTP/1.1 (WebSockets upgrade from it).
func (p *Pair) Config() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := p.Certificate(); c != nil {
				return c, nil
			}
			return nil, errors.New("no certificate")
		},
	}
}

// Leaf is the certificate in use.
func (p *Pair) Leaf() *x509.Certificate {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cert.Leaf
}

// Fingerprint is a certificate's SHA-256, as hex pairs.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	h := hex.EncodeToString(sum[:])
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(strings.ToUpper(h[i : i+2]))
	}
	return b.String()
}

// Names are the names a certificate is for.
func Names(c *x509.Certificate) []string {
	names := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) == 0 && c.Subject.CommonName != "" {
		names = append(names, c.Subject.CommonName)
	}
	return names
}

// Describe says what a certificate is, for the log.
func Describe(c *x509.Certificate) string {
	issuer := c.Issuer.CommonName
	if issuer == "" {
		issuer = c.Issuer.String()
	}
	return fmt.Sprintf("for %s, issued by %s, valid until %s, SHA-256 %s", strings.Join(Names(c), ", "), issuer,
		c.NotAfter.UTC().Format(time.RFC3339), Fingerprint(c))
}

// Status is the certificate in use, for server.status.
func (p *Pair) Status() map[string]any {
	c := p.Leaf()
	issuer := c.Issuer.CommonName
	if issuer == "" {
		issuer = c.Issuer.String()
	}
	return map[string]any{"names": Names(c), "issuer": issuer,
		"not_before": c.NotBefore.UTC().Format(time.RFC3339), "not_after": c.NotAfter.UTC().Format(time.RFC3339),
		"sha256": Fingerprint(c), "cert_file": p.CertFile}
}

// Check warns if the certificate in use has expired or soon will.
func (p *Pair) Check() { p.warn(p.Leaf(), time.Now()) }
