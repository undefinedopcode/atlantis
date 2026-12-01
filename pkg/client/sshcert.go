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
	in, err := SignInSSHWith(ctx, ep, SSHOptions{HTTPClient: client, CertLoginCommand: os.Getenv(CertLoginCommandEnv),
		CertLoginSetting: CertLoginCommandEnv, Terminal: true})
	if err != nil {
		return "", "", err
	}
	return in.Token, in.Fingerprint, nil
}

// SSHSignIn is a sign-in with one of ssh-agent's keys.
type SSHSignIn struct {
	Token       string      // what a connection carries (Authorization: Bearer)
	Fingerprint string      // the key's (a certificate's key's)
	Comment     string      // the agent's comment on it
	Expires     time.Time   // when the token runs out (zero: the server didn't say)
	Certificate *SignInCert // the certificate signed in with, if one was
}

// SignInCert is what a certificate signed in with says.
type SignInCert struct {
	KeyID       string
	Principals  []string
	CA          string    // the CA's fingerprint
	ValidBefore time.Time // zero: forever
}

// SSHOptions are how SignInSSHWith signs in.
type SSHOptions struct {
	HTTPClient *http.Client
	// CertLoginCommand gets a new certificate into ssh-agent when no key
	// may sign in and the server takes certificates (run by the shell,
	// with ATLANTIS_SERVER set); empty: none, and the error says what the
	// certificates on disk show, naming CertLoginSetting as the fix.
	CertLoginCommand string
	CertLoginSetting string
	// Terminal runs the command on this process's terminal (it may ask, or
	// say where to go); without, its output is only kept for the error.
	Terminal bool
}

// SignInSSHWith signs in with ssh-agent's keys, certificates first; when
// none may and the server takes certificates, the certificate login
// command gets one and they're tried again, once.
func SignInSSHWith(ctx context.Context, ep Endpoint, o SSHOptions) (*SSHSignIn, error) {
	attempt := func() (*SSHSignIn, [][]byte, error) {
		actx, cancel := context.WithTimeout(ctx, keysTimeout)
		defer cancel()
		return signInSSH(actx, ep, o.HTTPClient)
	}
	in, blobs, err := attempt()
	var none *noKeyError
	if err == nil || !errors.As(err, &none) {
		return in, err
	}
	base, berr := httpBase(ep)
	tctx, cancel := context.WithTimeout(ctx, keysTimeout)
	takes := berr == nil && takesCertificates(tctx, o.HTTPClient, base)
	cancel()
	if !takes {
		return nil, err
	}
	command := strings.TrimSpace(o.CertLoginCommand)
	if command == "" {
		home, _ := os.UserHomeDir()
		setting := o.CertLoginSetting
		if setting == "" {
			setting = CertLoginCommandEnv
		}
		return nil, fmt.Errorf("%w; %s", err, CertHint(diskCertificates(home), blobs, time.Now(), setting))
	}
	if o.Terminal {
		fmt.Fprintf(os.Stderr, "atlantis: getting an SSH certificate (%s)\n", o.CertLoginSetting)
	}
	if rerr := runCertLogin(ctx, command, base, o.Terminal); rerr != nil {
		return nil, fmt.Errorf("%w; %v", err, rerr)
	}
	in, _, err = attempt()
	if err != nil {
		return nil, fmt.Errorf("%w (after the certificate login command)", err)
	}
	return in, nil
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

func runCertLogin(ctx context.Context, command, server string, terminal bool) error {
	ctx, cancel := context.WithTimeout(ctx, certLoginTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	cmd.Env = append(os.Environ(), "ATLANTIS_SERVER="+server)
	var errOut bytes.Buffer
	// On the terminal: a login may ask, or say where to go.
	cmd.Stderr = &errOut
	if terminal {
		cmd.Stdin, cmd.Stdout = os.Stdin, os.Stderr
		cmd.Stderr = io.MultiWriter(os.Stderr, &errOut)
	}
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
