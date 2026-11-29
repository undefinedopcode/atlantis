package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/undefinedopcode/atlantis/internal/sshauth"
)

type testKey struct {
	signer ssh.Signer
	pub    ssh.PublicKey
	fp     string
	line   string // its authorized_keys line
}

func newTestKey(t *testing.T, comment string) testKey {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " " + comment
	return testKey{signer: s, pub: s.PublicKey(), fp: ssh.FingerprintSHA256(s.PublicKey()), line: line}
}

func postJSON(t *testing.T, url string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader = http.NoBody
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	resp, err := http.Post(url, "application/json", rd)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	data, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("%s: %d %q", url, resp.StatusCode, data)
	}
	return resp.StatusCode, m
}

// signIn signs in with a key in a namespace; it gives the status and reply.
func signInAs(t *testing.T, base string, k testKey, namespace string) (int, map[string]any, string) {
	t.Helper()
	st, ch := postJSON(t, base+"/api/auth/ssh/challenge", nil)
	if st != 200 {
		return st, ch, ""
	}
	challenge := ch["challenge"].(string)
	sig, err := k.signer.Sign(rand.Reader, sshauth.SignedData(namespace, sshauth.Message(challenge, ch["host_id"].(string))))
	if err != nil {
		t.Fatal(err)
	}
	st, m := postJSON(t, base+"/api/auth/ssh/login", map[string]any{"version": 1, "challenge": challenge,
		"public_key": k.line, "signature": base64.StdEncoding.EncodeToString(sshauth.MarshalSignature(k.pub, namespace, sig))})
	return st, m, challenge
}

func connectWith(t *testing.T, url, token string) (*rex, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, resp, err := websocket.Dial(ctx, url+"/api/control", &websocket.DialOptions{Subprotocols: []string{controlProtocol},
		HTTPHeader: http.Header{"Authorization": {"Bearer " + token}}})
	if err != nil {
		if resp != nil {
			b, _ := io.ReadAll(resp.Body)
			return nil, &json.UnsupportedValueError{Str: resp.Status + " " + string(b)}
		}
		return nil, err
	}
	t.Cleanup(func() { c.CloseNow() })
	r := &rex{t: t, conn: c}
	r.write(map[string]any{"type": "hello", "api_revision": apiRevision, "api_min_revision": 8,
		"client": map[string]any{"name": "test", "kind": "app", "platform": "linux"}})
	if r.welcome = r.read(); r.welcome["type"] != "welcome" {
		t.Fatalf("no welcome: %v", r.welcome)
	}
	return r, nil
}

func TestSSHSignIn(t *testing.T) {
	dir := t.TempDir()
	keysPath, accountsPath := filepath.Join(dir, "authorized_keys"), filepath.Join(dir, "accounts.jsonc")
	mine, friend, stranger := newTestKey(t, "me@laptop"), newTestKey(t, "friend@desk"), newTestKey(t, "x")
	srv, url := startWith(t, Options{AuthorizedKeysPath: keysPath, AccountsPath: accountsPath})
	base := "http" + strings.TrimPrefix(url, "ws")

	// No keys: nothing to sign in with.
	if st, m := postJSON(t, base+"/api/auth/ssh/challenge", nil); st != 404 || m["code"] != "authentication_unavailable" {
		t.Fatalf("no keys: %d %v", st, m)
	}

	// The account's own key; and a friend's, through the accounts file,
	// which leaves anonymous callers out.
	os.WriteFile(keysPath, []byte(mine.line+"\n"), 0o600)
	writeAccounts(t, accountsPath, `{"version": 1, "accounts": {"`+self().Name+`": {"principals": ["ssh:`+friend.fp+`"]}}}`)
	if err := srv.LoadAuthorizedKeys(); err != nil {
		t.Fatal(err)
	}
	if err := srv.LoadAccounts(); err != nil {
		t.Fatal(err)
	}
	// Keys, no CA: certificates can't sign in, and the challenge says so.
	if st, ch := postJSON(t, base+"/api/auth/ssh/challenge", nil); st != 200 || ch["certificates"] != false {
		t.Fatalf("challenge without a CA: %d %v", st, ch)
	}
	if st, m := refusedDial(t, url+"/api/control", controlProtocol); st != 403 || m["code"] != "account_not_listed" ||
		len(m["methods"].([]any)) != 1 {
		t.Fatalf("anonymous: %d %v", st, m)
	}

	st, m, used := signInAs(t, base, mine, sshauth.Namespace)
	if st != 200 || m["fingerprint"] != mine.fp || m["own_key"] != true {
		t.Fatalf("own key: %d %v", st, m)
	}
	own, err := connectWith(t, url, m["token"].(string))
	if err != nil {
		t.Fatalf("own key's token: %v", err)
	}
	if p := own.must("server.whoami", map[string]any{})["principal"].(map[string]any); p["kind"] != "ssh" ||
		p["display"] != "me@laptop" || p["fingerprint"] != mine.fp {
		t.Fatalf("whoami: %v", p)
	}

	st, m, _ = signInAs(t, base, friend, sshauth.Namespace)
	if st != 200 || m["own_key"] != false {
		t.Fatalf("friend: %d %v", st, m)
	}
	friendToken := m["token"].(string)
	friendConn, err := connectWith(t, url, friendToken)
	if err != nil {
		t.Fatalf("friend's token: %v", err)
	}

	// Refused: a key nobody listed; a signature made for something else
	// (git's namespace); a challenge used already; a made-up token.
	if st, m, _ := signInAs(t, base, stranger, sshauth.Namespace); st != 403 || m["code"] != "key_not_authorized" {
		t.Fatalf("stranger: %d %v", st, m)
	}
	if st, m, _ := signInAs(t, base, mine, "git"); st != 401 || !strings.Contains(m["error"].(string), `"git"`) {
		t.Fatalf("git namespace: %d %v", st, m)
	}
	sig, _ := mine.signer.Sign(rand.Reader, sshauth.SignedData(sshauth.Namespace, sshauth.Message(used, srv.hostID)))
	if st, m := postJSON(t, base+"/api/auth/ssh/login", map[string]any{"version": 1, "challenge": used, "public_key": mine.line,
		"signature": base64.StdEncoding.EncodeToString(sshauth.MarshalSignature(mine.pub, sshauth.Namespace, sig))}); st != 401 ||
		m["code"] != "authentication_failed" {
		t.Fatalf("replayed: %d %v", st, m)
	}
	// Signed by one key, claimed as another's.
	st, ch := postJSON(t, base+"/api/auth/ssh/challenge", nil)
	sig, _ = stranger.signer.Sign(rand.Reader, sshauth.SignedData(sshauth.Namespace, sshauth.Message(ch["challenge"].(string), srv.hostID)))
	if st, m := postJSON(t, base+"/api/auth/ssh/login", map[string]any{"version": 1, "challenge": ch["challenge"], "public_key": mine.line,
		"signature": base64.StdEncoding.EncodeToString(sshauth.MarshalSignature(stranger.pub, sshauth.Namespace, sig))}); st != 401 ||
		!strings.Contains(m["error"].(string), "another key") {
		t.Fatalf("claimed another key: %d %v", st, m)
	}
	if _, err := connectWith(t, url, "made-up"); err == nil || !strings.Contains(err.Error(), "authentication_expired") {
		t.Fatalf("made-up token: %v", err)
	}

	// Away from this machine: only over TLS. Over TLS, a caller the
	// transport refuses is told to sign in.
	remote := func(path string, tlsOn bool, method string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.RemoteAddr = "203.0.113.5:4000"
		if tlsOn {
			req.TLS = &tls.ConnectionState{}
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		return w
	}
	if w := remote("/api/auth/ssh/challenge", false, "POST"); w.Code != 403 || !strings.Contains(w.Body.String(), "insecure_transport") {
		t.Fatalf("plain http from afar: %d %s", w.Code, w.Body)
	}
	if w := remote("/api/auth/ssh/challenge", true, "POST"); w.Code != 200 {
		t.Fatalf("TLS from afar: %d %s", w.Code, w.Body)
	}
	if w := remote("/api/control", true, "GET"); w.Code != 401 || !strings.Contains(w.Body.String(), `"methods":["ssh"]`) {
		t.Fatalf("unidentified over TLS: %d %s", w.Code, w.Body)
	}

	// Taking the friend's key out of the accounts file closes its
	// connection and ends its sign-in; the account's own key is untouched.
	writeAccounts(t, accountsPath, `{"version": 1, "accounts": {"`+self().Name+`": {"principals": ["identified"]}}}`)
	srv.ReloadConfig()
	if !friendConn.closed() {
		t.Fatal("the friend's connection survived")
	}
	if _, err := connectWith(t, url, friendToken); err == nil {
		t.Fatal("the friend's token still works")
	}
	own.must("server.whoami", map[string]any{})
	// So does taking the account's own key out of its file.
	os.WriteFile(keysPath, []byte("# none\n"), 0o600)
	srv.ReloadConfig()
	if !own.closed() {
		t.Fatal("the own key's connection survived")
	}
}

// certKey is a key with a certificate signed by ca.
func certKey(t *testing.T, ca ssh.Signer, id string, principals []string, life time.Duration) testKey {
	t.Helper()
	k := newTestKey(t, "")
	cert := &ssh.Certificate{Key: k.pub, KeyId: id, CertType: ssh.UserCert, ValidPrincipals: principals, Serial: 7,
		ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(time.Now().Add(life).Unix())}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewCertSigner(cert, k.signer)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{signer: signer, pub: cert, fp: k.fp, line: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))}
}

func TestSSHCertSignIn(t *testing.T) {
	dir := t.TempDir()
	keysPath, caPath, revokedPath, accountsPath := filepath.Join(dir, "authorized_keys"), filepath.Join(dir, "cas"),
		filepath.Join(dir, "revoked"), filepath.Join(dir, "accounts.jsonc")
	ca, other := newTestKey(t, "corp-ca"), newTestKey(t, "other-ca")
	os.WriteFile(caPath, []byte(ca.line+"\n"), 0o600)
	writeAccounts(t, accountsPath, `{"version": 1, "accounts": {"`+self().Name+`": {"principals": ["sshcert:carol"]}}}`)
	srv, url := startWith(t, Options{AuthorizedKeysPath: keysPath, TrustedCAKeysPath: caPath, RevokedKeysPath: revokedPath,
		AccountsPath: accountsPath})
	if err := srv.LoadAuthorizedKeys(); err != nil {
		t.Fatal(err)
	}
	if err := srv.LoadAccounts(); err != nil {
		t.Fatal(err)
	}
	base := "http" + strings.TrimPrefix(url, "ws")
	// A CA trusted: the challenge says certificates may sign in.
	if st, ch := postJSON(t, base+"/api/auth/ssh/challenge", nil); st != 200 || ch["certificates"] != true {
		t.Fatalf("challenge with a CA: %d %v", st, ch)
	}

	// A certificate naming the account: its own; its token ends with it.
	mine := certKey(t, ca.signer, "me@corp", []string{self().Name}, 30*time.Minute)
	st, m, _ := signInAs(t, base, mine, sshauth.Namespace)
	if st != 200 || m["own_key"] != true || m["expires_in"].(float64) > 1800 {
		t.Fatalf("own certificate: %d %v", st, m)
	}
	if c := m["certificate"].(map[string]any); c["key_id"] != "me@corp" || c["valid_before"] == nil {
		t.Fatalf("certificate reply %v", c)
	}
	own, err := connectWith(t, url, m["token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if p := own.must("server.whoami", map[string]any{})["principal"].(map[string]any); p["kind"] != "ssh-cert" ||
		p["key_id"] != "me@corp" || p["display"] != "me@corp" {
		t.Fatalf("whoami: %v", p)
	}

	// Another principal: only through the accounts file.
	carol := certKey(t, ca.signer, "carol@corp", []string{"carol"}, time.Hour)
	st, m, _ = signInAs(t, base, carol, sshauth.Namespace)
	if st != 200 || m["own_key"] != false {
		t.Fatalf("carol: %d %v", st, m)
	}
	carolConn, err := connectWith(t, url, m["token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	dave := certKey(t, ca.signer, "dave@corp", []string{"dave"}, time.Hour)
	if st, m, _ := signInAs(t, base, dave, sshauth.Namespace); st != 403 || !strings.Contains(m["error"].(string), "doesn't name it") {
		t.Fatalf("dave: %d %v", st, m)
	}
	// Signed by a CA nobody trusts; expired.
	if st, m, _ := signInAs(t, base, certKey(t, other.signer, "x", []string{self().Name}, time.Hour), sshauth.Namespace); st != 403 ||
		!strings.Contains(m["error"].(string), "isn't trusted") {
		t.Fatalf("untrusted CA: %d %v", st, m)
	}
	if st, m, _ := signInAs(t, base, certKey(t, ca.signer, "old", []string{self().Name}, -5*time.Minute), sshauth.Namespace); st != 403 ||
		!strings.Contains(m["error"].(string), "expired") {
		t.Fatalf("expired: %d %v", st, m)
	}

	// The same CA as a cert-authority line with principals=: carol's
	// certificate is then the account's own.
	os.WriteFile(keysPath, []byte(`cert-authority,principals="carol" `+ca.line+"\n"), 0o600)
	os.WriteFile(caPath, nil, 0o600)
	srv.ReloadConfig()
	st, m, _ = signInAs(t, base, carol, sshauth.Namespace)
	if st != 200 || m["own_key"] != true {
		t.Fatalf("carol by principals=: %d %v", st, m)
	}

	// Revoking the CA closes every connection it let in.
	os.WriteFile(revokedPath, []byte(ca.line+"\n"), 0o600)
	srv.ReloadConfig()
	if !own.closed() || !carolConn.closed() {
		t.Fatal("connections survived revoking their CA")
	}
	if st, m, _ := signInAs(t, base, carol, sshauth.Namespace); st != 403 || !strings.Contains(m["error"].(string), "revoked") {
		t.Fatalf("after revoking: %d %v", st, m)
	}
}
