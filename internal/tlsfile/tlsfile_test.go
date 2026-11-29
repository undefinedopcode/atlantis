package tlsfile

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// selfSigned writes a certificate for localhost and its key.
func selfSigned(t *testing.T, certFile, keyFile string, cn string, until time.Time) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		Issuer: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: until,
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600)
	c, _ := x509.ParseCertificate(der)
	return c
}

type logs struct {
	mu   sync.Mutex
	text []string
}

func (l *logs) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.text = append(l.text, strings.TrimSpace(sprintf(f, a...)))
}

func (l *logs) has(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, t := range l.text {
		if strings.Contains(t, s) {
			return true
		}
	}
	return false
}

// handshake connects to a TLS server and says which certificate it got.
func handshake(t *testing.T, addr string, roots *x509.CertPool) (*x509.Certificate, error) {
	t.Helper()
	c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: roots, ServerName: "localhost", NextProtos: []string{"http/1.1"}})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	st := c.ConnectionState()
	if st.NegotiatedProtocol != "http/1.1" {
		t.Errorf("ALPN %q", st.NegotiatedProtocol)
	}
	return st.PeerCertificates[0], nil
}

func TestPair(t *testing.T) {
	checkEvery = 0 // look at the files at every handshake
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if _, err := Load(certFile, keyFile, nil); err == nil {
		t.Fatal("loaded without files")
	}
	first := selfSigned(t, certFile, keyFile, "first", time.Now().Add(90*24*time.Hour))
	var l logs
	p, err := Load(certFile, keyFile, l.logf)
	if err != nil {
		t.Fatal(err)
	}
	if !l.has("TLS certificate for localhost, 127.0.0.1, issued by first") || l.has("expires") {
		t.Fatalf("log %q", l.text)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", p.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(first)
	if got, err := handshake(t, ln.Addr().String(), roots); err != nil || !got.Equal(first) {
		t.Fatalf("first: %v", err)
	}
	// TLS 1.1 is refused.
	if c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS11}); err == nil {
		c.Close()
		t.Fatal("TLS 1.1 accepted")
	}

	// A renewal is taken up at the next handshake, without a reload.
	time.Sleep(10 * time.Millisecond) // a later modification time
	second := selfSigned(t, certFile, keyFile, "second", time.Now().Add(5*24*time.Hour))
	os.Chtimes(certFile, time.Now().Add(time.Second), time.Now().Add(time.Second))
	roots.AddCert(second)
	if got, err := handshake(t, ln.Addr().String(), roots); err != nil || !got.Equal(second) {
		t.Fatalf("renewed: %v %v", err, got.Subject)
	}
	if !l.has("expires in") {
		t.Fatalf("no expiry warning: %q", l.text)
	}

	// A broken renewal keeps the certificate in use.
	os.WriteFile(certFile, []byte("not a certificate"), 0o600)
	os.Chtimes(certFile, time.Now().Add(2*time.Second), time.Now().Add(2*time.Second))
	if got, err := handshake(t, ln.Addr().String(), roots); err != nil || !got.Equal(second) {
		t.Fatalf("broken renewal: %v", err)
	}
	if !l.has("keeping the certificate in use") {
		t.Fatalf("log %q", l.text)
	}
	if err := p.Reload(); err == nil {
		t.Fatal("reload of a broken file succeeded")
	}
	st := p.Status()
	if st["issuer"] != "second" || st["sha256"] != Fingerprint(second) || len(st["names"].([]string)) != 2 {
		t.Fatalf("status %v", st)
	}

	// A key that isn't the certificate's is refused.
	selfSigned(t, certFile, keyFile, "third", time.Now().Add(time.Hour))
	other := filepath.Join(dir, "other.pem")
	selfSigned(t, filepath.Join(dir, "c2.pem"), other, "x", time.Now().Add(time.Hour))
	if _, err := Load(certFile, other, nil); err == nil {
		t.Fatal("a mismatched key loaded")
	}
	// Expired: said so.
	selfSigned(t, certFile, keyFile, "old", time.Now().Add(-time.Minute))
	var l2 logs
	if _, err := Load(certFile, keyFile, l2.logf); err != nil || !l2.has("has expired") {
		t.Fatalf("expired: %v %q", err, l2.text)
	}
}

func sprintf(f string, a ...any) string { return fmt.Sprintf(f, a...) }
