package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// CertLoginCommandEnv names a command that gets a new SSH certificate into
// ssh-agent (step ssh login, tsh login, ...). When a server that takes
// certificates refuses every key, it is run (with ATLANTIS_SERVER set, on
// the terminal) and the sign-in tried again, once.
const CertLoginCommandEnv = "ATLANTIS_CERT_LOGIN_COMMAND"

// certLoginTimeout: time for a login in the browser, or a passphrase;
// keysTimeout: for trying the agent's keys.
const (
	certLoginTimeout = 5 * time.Minute
	keysTimeout      = 30 * time.Second
)

// noKeyError: no key in ssh-agent may sign in (or there are none).
type noKeyError struct{ msg string }

func (e *noKeyError) Error() string { return e.msg }

// SignInSSH signs in to a server's http(s) endpoint with the keys in
// ssh-agent ($SSH_AUTH_SOCK), trying each in turn, and gives the token a
// connection carries. When no key may, and the server takes certificates,
// $ATLANTIS_CERT_LOGIN_COMMAND gets a new one and the keys are tried again;
// without it, the error says what the certificates on disk show.
func SignInSSH(ctx context.Context, ep Endpoint, client *http.Client) (token, fingerprint string, err error) {
	attempt := func() (string, string, [][]byte, error) {
		actx, cancel := context.WithTimeout(ctx, keysTimeout)
		defer cancel()
		return signInSSH(actx, ep, client)
	}
	token, fingerprint, blobs, err := attempt()
	var none *noKeyError
	if err == nil || !errors.As(err, &none) {
		return token, fingerprint, err
	}
	base, berr := httpBase(ep)
	tctx, cancel := context.WithTimeout(ctx, keysTimeout)
	takes := berr == nil && takesCertificates(tctx, client, base)
	cancel()
	if !takes {
		return "", "", err
	}
	command := strings.TrimSpace(os.Getenv(CertLoginCommandEnv))
	if command == "" {
		home, _ := os.UserHomeDir()
		return "", "", fmt.Errorf("%w; %s", err, CertHint(diskCertificates(home), blobs, time.Now(), CertLoginCommandEnv))
	}
	fmt.Fprintf(os.Stderr, "atlantis: getting an SSH certificate (%s)\n", CertLoginCommandEnv)
	if rerr := runCertLogin(ctx, command, base); rerr != nil {
		return "", "", fmt.Errorf("%w; %v", err, rerr)
	}
	token, fingerprint, _, err = attempt()
	if err != nil {
		return "", "", fmt.Errorf("%w (after %s)", err, CertLoginCommandEnv)
	}
	return token, fingerprint, nil
}

// takesCertificates: whether the server trusts a CA (its challenge says).
func takesCertificates(ctx context.Context, client *http.Client, base string) bool {
	if client == nil {
		client = http.DefaultClient
	}
	var ch struct {
		Certificates bool `json:"certificates"`
	}
	return post(ctx, client, base+"/api/auth/ssh/challenge", nil, &ch) == nil && ch.Certificates
}

func runCertLogin(ctx context.Context, command, server string) error {
	ctx, cancel := context.WithTimeout(ctx, certLoginTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	cmd.Env = append(os.Environ(), "ATLANTIS_SERVER="+server)
	var errOut bytes.Buffer
	// On the terminal: a login may ask, or say where to go.
	cmd.Stdin, cmd.Stdout = os.Stdin, os.Stderr
	cmd.Stderr = io.MultiWriter(os.Stderr, &errOut)
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errOut.String())
		if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
			msg = msg[i+1:]
		}
		if msg != "" {
			return fmt.Errorf("the certificate login command failed: %v: %s", err, msg)
		}
		return fmt.Errorf("the certificate login command failed: %v", err)
	}
	return nil
}

// DiskCert is a certificate found in ~/.ssh (NAME-cert.pub).
type DiskCert struct {
	Path        string
	KeyID       string
	ValidBefore time.Time // zero: forever
	Blob        []byte
}

func diskCertificates(home string) []DiskCert {
	if home == "" {
		return nil
	}
	paths, _ := filepath.Glob(filepath.Join(home, ".ssh", "*-cert.pub"))
	var out []DiskCert
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
		if err != nil {
			continue
		}
		c, ok := pub.(*ssh.Certificate)
		if !ok || c.CertType != ssh.UserCert {
			continue
		}
		d := DiskCert{Path: p, KeyID: c.KeyId, Blob: c.Marshal()}
		if c.ValidBefore != ssh.CertTimeInfinity {
			d.ValidBefore = time.Unix(int64(c.ValidBefore), 0)
		}
		out = append(out, d)
	}
	return out
}

// CertHint says why no certificate got in, from those on disk and the
// keys in the agent (their blobs), and how to get one: for a server that
// takes certificates and refused every key.
func CertHint(certs []DiskCert, agentBlobs [][]byte, now time.Time, commandEnv string) string {
	held := map[string]bool{}
	for _, b := range agentBlobs {
		held[string(b)] = true
	}
	what := "this server takes SSH certificates, and ssh-agent holds none it accepts"
	// The newest first: the one that matters.
	sort.Slice(certs, func(i, j int) bool { return certs[i].ValidBefore.After(certs[j].ValidBefore) })
	for _, c := range certs {
		name := tildePath(c.Path)
		switch {
		case !c.ValidBefore.IsZero() && !now.Before(c.ValidBefore):
			what += fmt.Sprintf("; %s (%q) expired %s", name, c.KeyID, when(c.ValidBefore, now))
		case !held[string(c.Blob)]:
			what += fmt.Sprintf("; %s (%q) is valid but not in ssh-agent (ssh-add %s)", name, c.KeyID,
				strings.TrimSuffix(name, "-cert.pub"))
		default:
			continue
		}
		break
	}
	return what + fmt.Sprintf(": get a new one from your CA (step ssh login, tsh login), or set %s to the command that does", commandEnv)
}

func tildePath(p string) string {
	if home, err := os.UserHomeDir(); err == nil && home != "" && strings.HasPrefix(p, home+string(filepath.Separator)) {
		return "~" + p[len(home):]
	}
	return p
}

// when is "at 15:04" today, "on Jan 2 at 15:04" this year, else with
// the year.
func when(t, now time.Time) string {
	t, now = t.Local(), now.Local()
	switch {
	case t.Format("2006-01-02") == now.Format("2006-01-02"):
		return "at " + t.Format("15:04")
	case t.Year() == now.Year():
		return "on " + t.Format("Jan 2 at 15:04")
	}
	return "on " + t.Format("Jan 2 2006 at 15:04")
}
