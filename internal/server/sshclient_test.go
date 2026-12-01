package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	atl "github.com/undefinedopcode/atlantis/pkg/client"
)

// serveAgent serves an in-memory ssh-agent on a socket, as SSH_AUTH_SOCK.
func serveAgent(t *testing.T, keys ...agent.AddedKey) agent.Agent {
	t.Helper()
	ring := agent.NewKeyring()
	for _, k := range keys {
		if err := ring.Add(k); err != nil {
			t.Fatal(err)
		}
	}
	sock := filepath.Join(t.TempDir(), "agent")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { agent.ServeAgent(ring, c); c.Close() }()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sock)
	return ring
}

// SignInSSHWith, as an app uses it: a certificate's sign-in says who and
// until when; with none that may, the certificate login command is run
// (without a terminal) and the keys tried again.
func TestSignInSSHWith(t *testing.T) {
	dir := t.TempDir()
	caPath := filepath.Join(dir, "cas")
	ca := newTestKey(t, "corp-ca")
	os.WriteFile(caPath, []byte(ca.line+"\n"), 0o600)
	srv, url := startWith(t, Options{AuthorizedKeysPath: filepath.Join(dir, "keys"), TrustedCAKeysPath: caPath})
	if err := srv.LoadAuthorizedKeys(); err != nil {
		t.Fatal(err)
	}
	ep, err := atl.ParseEndpoint(url, "")
	if err != nil {
		t.Fatal(err)
	}

	// A key nobody trusts: the command runs, and it still fails, saying so.
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	serveAgent(t, agent.AddedKey{PrivateKey: stranger, Comment: "stranger"})
	ran := filepath.Join(dir, "ran")
	_, err = atl.SignInSSHWith(context.Background(), ep, atl.SSHOptions{
		CertLoginCommand: "echo \"$ATLANTIS_SERVER\" > " + ran})
	if err == nil || !strings.Contains(err.Error(), "after the certificate login command") {
		t.Fatalf("err %v", err)
	}
	if b, _ := os.ReadFile(ran); !strings.HasPrefix(string(b), "http://") {
		t.Fatalf("the command saw ATLANTIS_SERVER %q", b)
	}
	// Without a command: the hint names the setting.
	_, err = atl.SignInSSHWith(context.Background(), ep, atl.SSHOptions{CertLoginSetting: "the login setting"})
	if err == nil || !strings.Contains(err.Error(), "the login setting") {
		t.Fatalf("err %v", err)
	}

	// A certificate: signed in, as it says, until it ends.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	end := time.Now().Add(20 * time.Minute).Truncate(time.Second)
	cert := &ssh.Certificate{Key: sshPub, KeyId: "me@corp", CertType: ssh.UserCert, ValidPrincipals: []string{self().Name},
		ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(end.Unix())}
	if err := cert.SignCert(rand.Reader, ca.signer); err != nil {
		t.Fatal(err)
	}
	serveAgent(t, agent.AddedKey{PrivateKey: priv, Certificate: cert, Comment: "corp"})
	in, err := atl.SignInSSHWith(context.Background(), ep, atl.SSHOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if in.Token == "" || in.Certificate == nil || in.Certificate.KeyID != "me@corp" || !in.Certificate.ValidBefore.Equal(end) ||
		in.Expires.After(end.Add(2*time.Second)) || in.Fingerprint != ssh.FingerprintSHA256(sshPub) {
		t.Fatalf("signed in %+v %+v", in, in.Certificate)
	}
}
