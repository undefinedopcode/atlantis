package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/undefinedopcode/atlantis/pkg/sshauth"
)

// maxKeys is how many of the agent's keys are offered, as ssh limits them.
const maxKeys = 8

// refusal is a server's JSON refusal.
type refusal struct {
	Error   string   `json:"error"`
	Code    string   `json:"code"`
	Methods []string `json:"methods"`
}

func (r refusal) offers(method string) bool {
	for _, m := range r.Methods {
		if m == method {
			return true
		}
	}
	return false
}

// signInSSH tries each of ssh-agent's keys, certificates first; it gives
// the agent's key blobs too (for CertHint).
func signInSSH(ctx context.Context, ep Endpoint, client *http.Client) (in *SSHSignIn, blobs [][]byte, err error) {
	sock := agentSocket()
	if sock == "" {
		return nil, nil, errors.New("the server asks for an SSH key, and no ssh-agent is running (SSH_AUTH_SOCK)")
	}
	conn, err := DialLocal(ctx, sock)
	if err != nil {
		return nil, nil, fmt.Errorf("ssh-agent: %w", err)
	}
	defer conn.Close()
	a := agent.NewClient(conn)
	keys, err := a.List()
	if err != nil {
		return nil, nil, fmt.Errorf("ssh-agent: %w", err)
	}
	comments := map[string]string{}
	for _, k := range keys {
		blobs = append(blobs, k.Blob)
		comments[string(k.Blob)] = k.Comment
	}
	if len(keys) == 0 {
		return nil, nil, &noKeyError{"the server asks for an SSH key, and ssh-agent has none (ssh-add)"}
	}
	base, err := httpBase(ep)
	if err != nil {
		return nil, blobs, err
	}
	if client == nil {
		client = http.DefaultClient
	}
	// Certificates first: a key's certificate says more than the key.
	var pubs []ssh.PublicKey
	for _, certs := range []bool{true, false} {
		for _, k := range keys {
			pub, err := ssh.ParsePublicKey(k.Blob)
			if _, isCert := pub.(*ssh.Certificate); err == nil && isCert == certs {
				pubs = append(pubs, pub)
			}
		}
	}
	var why []string
	for i, pub := range pubs {
		if i == maxKeys {
			break
		}
		in, err := signInWith(ctx, client, base, a, pub)
		if err == nil {
			in.Comment = comments[string(pub.Marshal())]
			return in, blobs, nil
		}
		var r *refusalError
		if errors.As(err, &r) && r.Code == "key_not_authorized" {
			why = append(why, err.Error())
			continue // the next key, then
		}
		return nil, blobs, err
	}
	return nil, blobs, &noKeyError{"none of ssh-agent's keys may sign in: " + strings.Join(why, "; ")}
}

type refusalError struct{ refusal }

func (e *refusalError) Error() string { return e.refusal.Error }

func signInWith(ctx context.Context, client *http.Client, base string, a agent.ExtendedAgent, pub ssh.PublicKey) (*SSHSignIn, error) {
	var ch struct {
		Version   int    `json:"version"`
		Challenge string `json:"challenge"`
		Namespace string `json:"namespace"`
		HostID    string `json:"host_id"`
	}
	if err := post(ctx, client, base+"/api/auth/ssh/challenge", nil, &ch); err != nil {
		return nil, err
	}
	if ch.Version != sshauth.Version || ch.Namespace != sshauth.Namespace {
		return nil, fmt.Errorf("the server signs in with version %d, namespace %q", ch.Version, ch.Namespace)
	}
	var flags agent.SignatureFlags
	if underlying(pub).Type() == ssh.KeyAlgoRSA {
		flags = agent.SignatureFlagRsaSha512
	}
	sig, err := a.SignWithFlags(pub, sshauth.SignedData(sshauth.Namespace, sshauth.Message(ch.Challenge, ch.HostID)), flags)
	if err != nil {
		return nil, fmt.Errorf("ssh-agent would not sign with %s: %w", ssh.FingerprintSHA256(pub), err)
	}
	req := map[string]any{"version": sshauth.Version, "challenge": ch.Challenge,
		"public_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		"signature":  base64.StdEncoding.EncodeToString(sshauth.MarshalSignature(pub, sshauth.Namespace, sig))}
	var out struct {
		Token       string `json:"token"`
		ExpiresIn   int    `json:"expires_in"`
		Certificate *struct {
			KeyID       string   `json:"key_id"`
			Principals  []string `json:"principals"`
			CA          string   `json:"ca"`
			ValidBefore string   `json:"valid_before"`
		} `json:"certificate"`
	}
	if err := post(ctx, client, base+"/api/auth/ssh/login", req, &out); err != nil {
		return nil, err
	}
	in := &SSHSignIn{Token: out.Token, Fingerprint: ssh.FingerprintSHA256(underlying(pub))}
	if out.ExpiresIn > 0 {
		in.Expires = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
	}
	if c := out.Certificate; c != nil {
		in.Certificate = &SignInCert{KeyID: c.KeyID, Principals: c.Principals, CA: c.CA}
		in.Certificate.ValidBefore, _ = time.Parse(time.RFC3339, c.ValidBefore)
	}
	return in, nil
}

// underlying is a certificate's key, or the key.
func underlying(pub ssh.PublicKey) ssh.PublicKey {
	if c, ok := pub.(*ssh.Certificate); ok {
		return c.Key
	}
	return pub
}

func post(ctx context.Context, client *http.Client, u string, body, out any) error {
	var rd io.Reader = http.NoBody
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		var r refusal
		if json.Unmarshal(data, &r) == nil && r.Error != "" {
			return &refusalError{r}
		}
		return fmt.Errorf("%s: %s", u, resp.Status)
	}
	return json.Unmarshal(data, out)
}

// httpBase is the http(s) address of a ws(s) endpoint.
func httpBase(ep Endpoint) (string, error) {
	if ep.Socket != "" {
		return "http://localhost", nil
	}
	u, err := url.Parse(ep.URL)
	if err != nil {
		return "", err
	}
	switch u.Scheme {
	case "wss":
		u.Scheme = "https"
	default:
		u.Scheme = "http"
	}
	u.Path, u.RawQuery = "", ""
	return u.String(), nil
}
