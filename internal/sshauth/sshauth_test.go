package sshauth

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// keygen makes a key with ssh-keygen and returns its private key file.
func keygen(t *testing.T, dir, kind string) string {
	t.Helper()
	path := filepath.Join(dir, kind)
	args := []string{"-q", "-t", kind, "-N", "", "-C", kind + "@test", "-f", path}
	if kind == "rsa" {
		args = append(args, "-b", "2048")
	}
	if out, err := exec.Command("ssh-keygen", args...).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	return path
}

func agentWith(t *testing.T, keyFile string) (agent.ExtendedAgent, ssh.PublicKey) {
	t.Helper()
	data, _ := os.ReadFile(keyFile)
	raw, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		t.Fatal(err)
	}
	a := agent.NewKeyring().(agent.ExtendedAgent)
	if err := a.Add(agent.AddedKey{PrivateKey: raw}); err != nil {
		t.Fatal(err)
	}
	keys, _ := a.List()
	return a, keys[0]
}

// sign signs as a client would, through an agent (SHA-2 for RSA).
func sign(t *testing.T, a agent.ExtendedAgent, key ssh.PublicKey, namespace string, msg []byte) []byte {
	t.Helper()
	var flags agent.SignatureFlags
	if key.Type() == ssh.KeyAlgoRSA {
		flags = agent.SignatureFlagRsaSha512
	}
	sig, err := a.SignWithFlags(key, SignedData(namespace, msg), flags)
	if err != nil {
		t.Fatal(err)
	}
	return MarshalSignature(key, namespace, sig)
}

func TestSignaturesAgreeWithOpenSSH(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	dir := t.TempDir()
	msg := Message("abc", "host-1")
	msgFile := filepath.Join(dir, "msg")
	os.WriteFile(msgFile, msg, 0o600)
	for _, kind := range []string{"ed25519", "ecdsa", "rsa"} {
		keyFile := keygen(t, dir, kind)

		// ssh-keygen -Y sign → Verify.
		out, err := exec.Command("ssh-keygen", "-Y", "sign", "-n", Namespace, "-f", keyFile, msgFile).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: ssh-keygen -Y sign: %v %s", kind, err, out)
		}
		armored, _ := os.ReadFile(msgFile + ".sig")
		os.Remove(msgFile + ".sig")
		block, _ := pem.Decode(armored)
		if block == nil || block.Type != "SSH SIGNATURE" {
			t.Fatalf("%s: armored %q", kind, armored)
		}
		key, err := Verify(block.Bytes, msg)
		if err != nil {
			t.Fatalf("%s: verify ssh-keygen's: %v", kind, err)
		}
		pubData, _ := os.ReadFile(keyFile + ".pub")
		want, _, _, _, _ := ssh.ParseAuthorizedKey(pubData)
		if !bytes.Equal(key.Marshal(), want.Marshal()) {
			t.Fatalf("%s: verified as another key", kind)
		}
		if _, err := Verify(block.Bytes, Message("abd", "host-1")); err == nil {
			t.Fatalf("%s: another message verified", kind)
		}

		// An agent's signature → ssh-keygen -Y check-novalidate.
		a, pub := agentWith(t, keyFile)
		blob := sign(t, a, pub, Namespace, msg)
		if _, err := Verify(blob, msg); err != nil {
			t.Fatalf("%s: verify our own: %v", kind, err)
		}
		sigFile := filepath.Join(dir, kind+".sig")
		os.WriteFile(sigFile, pem.EncodeToMemory(&pem.Block{Type: "SSH SIGNATURE", Bytes: blob}), 0o600)
		cmd := exec.Command("ssh-keygen", "-Y", "check-novalidate", "-n", Namespace, "-s", sigFile)
		cmd.Stdin = bytes.NewReader(msg)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: ssh-keygen -Y check-novalidate: %v %s", kind, err, out)
		}

		// Made for another namespace (git's, say): refused.
		other := sign(t, a, pub, "git", msg)
		if _, err := Verify(other, msg); err == nil || !strings.Contains(err.Error(), `"git"`) {
			t.Fatalf("%s: another namespace: %v", kind, err)
		}
	}
}

func TestRSASHA1Refused(t *testing.T) {
	dir := t.TempDir()
	a, pub := agentWith(t, keygen(t, dir, "rsa"))
	msg := Message("x", "h")
	sig, err := a.Sign(pub, SignedData(Namespace, msg)) // no flags: ssh-rsa, SHA-1
	if err != nil {
		t.Fatal(err)
	}
	if sig.Format != ssh.KeyAlgoRSA {
		t.Skipf("the keyring signed with %s", sig.Format)
	}
	if _, err := Verify(MarshalSignature(pub, Namespace, sig), msg); err == nil || !strings.Contains(err.Error(), "SHA-1") {
		t.Fatalf("SHA-1: %v", err)
	}
}

func TestLoadKeys(t *testing.T) {
	dir := t.TempDir()
	pub := func(kind string) string {
		b, _ := os.ReadFile(keygen(t, dir, kind) + ".pub")
		return strings.TrimSpace(string(b))
	}
	ed, ec, rsa := pub("ed25519"), pub("ecdsa"), pub("rsa")
	path := filepath.Join(dir, "authorized_keys")
	os.WriteFile(path, []byte("# mine\n"+ed+"\n"+
		`from="10.0.0.0/8,!10.9.9.9,192.168.1.?",expiry-time="20991231" `+ec+"\n"+
		`command="rsync --server" `+rsa+"\n"+
		`cert-authority `+ed+"\n"), 0o600)
	k, err := LoadKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Exists || len(k.ByFP) != 2 || len(k.Skipped) != 1 || len(k.CAs) != 1 {
		t.Fatalf("keys %d CAs %d skipped %q", len(k.ByFP), len(k.CAs), k.Skipped)
	}
	fp := func(line string) string {
		p, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(line))
		return ssh.FingerprintSHA256(p)
	}
	edKey, ecKey := k.ByFP[fp(ed)], k.ByFP[fp(ec)]
	if edKey.Comment != "ed25519@test" || edKey.Allows("203.0.113.5:1", time.Now()) != nil {
		t.Fatalf("ed25519 %+v", edKey)
	}
	for addr, ok := range map[string]bool{"10.1.2.3:5": true, "10.9.9.9:5": false, "192.168.1.7:5": true,
		"192.168.1.70:5": false, "203.0.113.5:5": false} {
		if got := ecKey.Allows(addr, time.Now()) == nil; got != ok {
			t.Errorf("from %s: %v", addr, got)
		}
	}
	if ecKey.Allows("10.1.2.3:5", time.Date(2100, 1, 2, 0, 0, 0, 0, time.Local)) == nil {
		t.Error("expired key allowed")
	}
	if _, ok := k.ByFP[fp(rsa)]; ok {
		t.Error("a command= key is allowed")
	}
	if none, err := LoadKeys(filepath.Join(dir, "none")); err != nil || none.Exists || len(none.ByFP) != 0 {
		t.Fatalf("missing: %v", err)
	}
	os.WriteFile(path, []byte("not a key\n"), 0o600)
	if _, err := LoadKeys(path); err == nil {
		t.Fatal("a broken file loaded")
	}
}

func TestChallenges(t *testing.T) {
	var c Challenges
	ch := c.New()
	if len(ch) < 40 || !c.Take(ch) || c.Take(ch) || c.Take("nope") {
		t.Fatal("a challenge works once")
	}
	if _, err := base64.RawURLEncoding.DecodeString(ch); err != nil {
		t.Fatal(err)
	}
}
