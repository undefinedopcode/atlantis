package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestCertHint(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	_, caKey, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caKey)
	now := time.Now()
	write := func(name, id string, before time.Time) []byte {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		sp, _ := ssh.NewPublicKey(pub)
		c := &ssh.Certificate{Key: sp, KeyId: id, CertType: ssh.UserCert, ValidPrincipals: []string{"me"},
			ValidAfter: uint64(now.Add(-2 * time.Hour).Unix()), ValidBefore: uint64(before.Unix())}
		if err := c.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(home, ".ssh", name), ssh.MarshalAuthorizedKey(c), 0o600)
		return c.Marshal()
	}

	// Nothing on disk: the hint alone.
	if h := CertHint(diskCertificates(home), nil, now, "X_CMD"); !strings.Contains(h, "takes SSH certificates") ||
		!strings.Contains(h, "set X_CMD") || strings.Contains(h, "expired") {
		t.Fatalf("nothing on disk: %s", h)
	}
	// An expired one: named, with when.
	write("id_ed25519-cert.pub", "alice-old", now.Add(-time.Hour))
	if h := CertHint(diskCertificates(home), nil, now, "X_CMD"); !strings.Contains(h, `id_ed25519-cert.pub ("alice-old") expired`) {
		t.Fatalf("expired: %s", h)
	}
	// A newer one, valid, not in the agent: that one, with ssh-add.
	blob := write("id_ecdsa-cert.pub", "alice-new", now.Add(time.Hour))
	if h := CertHint(diskCertificates(home), nil, now, "X_CMD"); !strings.Contains(h, `("alice-new") is valid but not in ssh-agent`) ||
		!strings.Contains(h, "ssh-add") || !strings.Contains(h, "/.ssh/id_ecdsa)") {
		t.Fatalf("not in the agent: %s", h)
	}
	// Held by the agent (and refused): the expired one is what's left to say.
	if h := CertHint(diskCertificates(home), [][]byte{blob}, now, "X_CMD"); !strings.Contains(h, `("alice-old") expired`) {
		t.Fatalf("held: %s", h)
	}
}
