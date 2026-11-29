package sshauth

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// certify signs a key's .pub with a CA through ssh-keygen -s, and returns
// the certificate.
func certify(t *testing.T, caFile, keyFile, id string, args ...string) *ssh.Certificate {
	t.Helper()
	all := append([]string{"-q", "-s", caFile, "-I", id}, args...)
	all = append(all, keyFile+".pub")
	if out, err := exec.Command("ssh-keygen", all...).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -s %v: %v %s", args, err, out)
	}
	data, err := os.ReadFile(keyFile + "-cert.pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(keyFile + "-cert.pub")
	return pub.(*ssh.Certificate)
}

func caOf(t *testing.T, caFile, options string) CAs {
	t.Helper()
	data, _ := os.ReadFile(caFile + ".pub")
	path := caFile + ".trusted"
	os.WriteFile(path, []byte(options+string(data)), 0o600)
	cas, ok, err := LoadCAs(path)
	if err != nil || !ok || len(cas) != 1 {
		t.Fatalf("LoadCAs: %v %v %d", err, ok, len(cas))
	}
	return cas
}

func TestCheckCert(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	dir := t.TempDir()
	ca := keygen(t, filepath.Join(dir), "ed25519")
	os.Rename(ca, filepath.Join(dir, "ca"))
	os.Rename(ca+".pub", filepath.Join(dir, "ca.pub"))
	ca = filepath.Join(dir, "ca")
	other := filepath.Join(dir, "other")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", other).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	userDir := filepath.Join(dir, "u")
	os.Mkdir(userDir, 0o700)
	user := keygen(t, userDir, "ecdsa")
	cas := caOf(t, ca, "")
	none := Revoked{}
	now := time.Now()
	const remote = "10.1.2.3:5555"

	check := func(cert *ssh.Certificate, cas CAs, revoked Revoked, account, remote string, at time.Time) (CertResult, string) {
		res, err := CheckCert(cert, cas, revoked, account, remote, at)
		if err != nil {
			return res, err.Error()
		}
		return res, ""
	}

	// Naming the account: its own. Naming others only: not, but valid.
	alice := certify(t, ca, user, "alice@corp", "-n", "alice,ops", "-V", "-5m:+1h", "-z", "42")
	if res, err := check(alice, cas, none, "alice", remote, now); err != "" || !res.Own || res.CA == nil {
		t.Fatalf("own: %+v %s", res, err)
	}
	if res, err := check(alice, cas, none, "bob", remote, now); err != "" || res.Own {
		t.Fatalf("someone else's: %+v %s", res, err)
	}
	// principals= on the CA line says which principals are the account.
	if res, err := check(alice, caOf(t, ca, `principals="ops" `), none, "bob", remote, now); err != "" || !res.Own {
		t.Fatalf("principals=ops: %+v %s", res, err)
	}
	if res, err := check(alice, caOf(t, ca, `principals="admins" `), none, "alice", remote, now); err != "" || res.Own {
		t.Fatalf("principals=admins for alice: %+v %s", res, err)
	}

	// Refused.
	otherCAs := caOf(t, other, "")
	cases := []struct {
		name string
		cert *ssh.Certificate
		cas  CAs
		rev  Revoked
		at   time.Time
		addr string
		want string
	}{
		{"untrusted CA", alice, otherCAs, none, now, remote, "isn't trusted here"},
		{"expired", alice, cas, none, now.Add(2 * time.Hour), remote, "expired at"},
		{"not yet valid", certify(t, ca, user, "later", "-n", "alice", "-V", "+1h:+2h"), cas, none, now, remote, "isn't valid until"},
		{"host certificate", certify(t, ca, user, "host", "-h", "-n", "alice"), cas, none, now, remote, "host certificate"},
		{"no principals", certify(t, ca, user, "anyone"), cas, none, now, remote, "names no principals"},
		{"force-command", certify(t, ca, user, "fc", "-n", "alice", "-O", "force-command=/bin/true"), cas, none, now, remote, "force-command"},
		{"unknown critical option", certify(t, ca, user, "crit", "-n", "alice", "-O", "critical:verify-required"), cas, none, now, remote, "unsupported critical option"},
		{"source-address", certify(t, ca, user, "src", "-n", "alice", "-O", "source-address=192.168.0.0/16"), cas, none, now, remote, "may not be used from"},
		{"key revoked", alice, cas, Revoked{ssh.FingerprintSHA256(alice.Key): true}, now, remote, "its key"},
		{"CA revoked", alice, cas, Revoked{ssh.FingerprintSHA256(alice.SignatureKey): true}, now, remote, "its CA"},
	}
	for _, c := range cases {
		if _, err := check(c.cert, c.cas, c.rev, "alice", c.addr, c.at); !strings.Contains(err, c.want) {
			t.Errorf("%s: %q, want %q", c.name, err, c.want)
		}
	}

	// Allowed: just inside the clock skew; source-address matching; an
	// open connection checked again (no address).
	soon := certify(t, ca, user, "soon", "-n", "alice", "-V", "+30s:+1h")
	if _, err := check(soon, cas, none, "alice", remote, now); err != "" {
		t.Errorf("within the skew: %s", err)
	}
	src := certify(t, ca, user, "src", "-n", "alice", "-O", "source-address=10.0.0.0/8")
	if _, err := check(src, cas, none, "alice", remote, now); err != "" {
		t.Errorf("source-address matching: %s", err)
	}
	if _, err := check(src, cas, none, "alice", "", now); err != "" {
		t.Errorf("no address: %s", err)
	}
	if !Expiry(alice).After(now) || !Expiry(certify(t, ca, user, "forever", "-n", "alice")).IsZero() {
		t.Error("Expiry")
	}

	// Signed through an agent holding the certificate: verified as the
	// certificate.
	data, _ := os.ReadFile(user)
	raw, _ := ssh.ParseRawPrivateKey(data)
	a := agent.NewKeyring().(agent.ExtendedAgent)
	if err := a.Add(agent.AddedKey{PrivateKey: raw, Certificate: alice}); err != nil {
		t.Fatal(err)
	}
	keys, _ := a.List()
	var certKey ssh.PublicKey
	for _, k := range keys {
		if pub, _ := ssh.ParsePublicKey(k.Blob); pub != nil {
			if _, ok := pub.(*ssh.Certificate); ok {
				certKey = pub
			}
		}
	}
	if certKey == nil {
		t.Fatal("the agent lists no certificate")
	}
	msg := Message("c", "h")
	got, err := Verify(sign(t, a, certKey, Namespace, msg), msg)
	if err != nil {
		t.Fatalf("verify a certificate's signature: %v", err)
	}
	if c, ok := got.(*ssh.Certificate); !ok || c.KeyId != "alice@corp" {
		t.Fatalf("verified as %T", got)
	}
}

func TestLoadRevokedAndCAs(t *testing.T) {
	dir := t.TempDir()
	k := keygen(t, dir, "ed25519")
	pub, _ := os.ReadFile(k + ".pub")
	path := filepath.Join(dir, "revoked")
	os.WriteFile(path, append([]byte("# gone\n"), pub...), 0o600)
	r, ok, err := LoadRevoked(path)
	parsed, _, _, _, _ := ssh.ParseAuthorizedKey(pub)
	if err != nil || !ok || !r.Has(parsed) {
		t.Fatalf("revoked: %v %v", err, r)
	}
	os.WriteFile(path, []byte("SSHKRL\n\x00\x00"), 0o600)
	if _, _, err := LoadRevoked(path); err == nil || !strings.Contains(err.Error(), "KRL") {
		t.Fatalf("KRL: %v", err)
	}
	if r, ok, err := LoadRevoked(filepath.Join(dir, "none")); err != nil || ok || len(r) != 0 {
		t.Fatal("missing revoked file")
	}
	if c, ok, err := LoadCAs(filepath.Join(dir, "none")); err != nil || ok || len(c) != 0 {
		t.Fatal("missing CA file")
	}
}
