package sshauth

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSH certificates, as sshd checks them: signed by a trusted user CA,
// within their validity, not revoked, and with only critical options
// understood. A certificate is the account itself when one of its
// principals is the account's name (or, for a cert-authority line with
// principals="…", one of those); otherwise only the accounts file can let
// it in (sshcert: principals).

// ClockSkew is how far a certificate's validity is stretched, for clocks
// that disagree a little.
const ClockSkew = time.Minute

// CA is a trusted user certificate authority.
type CA struct {
	Key         ssh.PublicKey
	Fingerprint string
	Comment     string
	Source      string   // the file and line it came from
	Principals  []string // principals="…" on a cert-authority line; nil: the account's name
	from        []string
}

// CAs are trusted CAs by fingerprint.
type CAs map[string]*CA

// LoadCAs reads a TrustedUserCAKeys-style file: one public key per line
// (options before it, as in authorized_keys, are allowed). A missing file
// is none.
func LoadCAs(path string) (CAs, bool, error) {
	cas := CAs{}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cas, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	for n, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pub, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, false, fmt.Errorf("%s:%d: %w", path, n+1, err)
		}
		ca, err := newCA(pub, comment, options, fmt.Sprintf("%s:%d", path, n+1))
		if err != nil {
			return nil, false, err
		}
		cas[ca.Fingerprint] = ca
	}
	return cas, true, nil
}

func newCA(pub ssh.PublicKey, comment string, options []string, source string) (*CA, error) {
	if _, ok := pub.(*ssh.Certificate); ok {
		return nil, fmt.Errorf("%s: a certificate, not a CA's key", source)
	}
	ca := &CA{Key: pub, Fingerprint: ssh.FingerprintSHA256(pub), Comment: comment, Source: source}
	for _, o := range options {
		name, value, _ := strings.Cut(o, "=")
		value = strings.Trim(value, `"`)
		switch strings.ToLower(name) {
		case "principals":
			ca.Principals = strings.Split(value, ",")
		case "from":
			ca.from = strings.Split(value, ",")
		}
	}
	return ca, nil
}

// Revoked are revoked keys (by fingerprint): plain keys, certificates'
// keys, or CAs'. A plain list of
// public keys, one per line, as sshd's RevokedKeys also takes (OpenSSH's
// binary KRL isn't read).
type Revoked map[string]bool

// LoadRevoked reads a revoked keys file. A missing file is none.
func LoadRevoked(path string) (Revoked, bool, error) {
	r := Revoked{}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return r, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if strings.HasPrefix(string(data), "SSHKRL\n") {
		return nil, false, fmt.Errorf("%s: an OpenSSH KRL, which isn't read; list the revoked public keys instead", path)
	}
	for n, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, false, fmt.Errorf("%s:%d: %w", path, n+1, err)
		}
		if c, ok := pub.(*ssh.Certificate); ok {
			pub = c.Key // a certificate revokes its key
		}
		r[ssh.FingerprintSHA256(pub)] = true
	}
	return r, true, nil
}

// Has says whether a key is revoked.
func (r Revoked) Has(k ssh.PublicKey) bool { return r[ssh.FingerprintSHA256(k)] }

// HasFingerprint says whether a key is revoked, by its fingerprint.
func (r Revoked) HasFingerprint(fp string) bool { return r[fp] }

// CertResult is a checked certificate.
type CertResult struct {
	CA  *CA
	Own bool // the account itself: a principal is its name (or the CA line's)
}

// CheckCert checks a user certificate presented from remote, for the
// account named account. An empty remote leaves out the address checks
// (source-address, from=): for checking an open connection again.
func CheckCert(cert *ssh.Certificate, cas CAs, revoked Revoked, account, remote string, now time.Time) (CertResult, error) {
	if cert.CertType != ssh.UserCert {
		return CertResult{}, errors.New("a host certificate, not a user's")
	}
	ca := cas[ssh.FingerprintSHA256(cert.SignatureKey)]
	if ca == nil {
		return CertResult{}, fmt.Errorf("certificate %q is signed by %s, which isn't trusted here",
			cert.KeyId, ssh.FingerprintSHA256(cert.SignatureKey))
	}
	if revoked.Has(cert.SignatureKey) {
		return CertResult{}, fmt.Errorf("certificate %q: its CA %s is revoked", cert.KeyId, ca.Fingerprint)
	}
	if revoked.Has(cert.Key) {
		return CertResult{}, fmt.Errorf("certificate %q: its key %s is revoked", cert.KeyId, ssh.FingerprintSHA256(cert.Key))
	}
	if len(cert.ValidPrincipals) == 0 {
		return CertResult{}, fmt.Errorf("certificate %q names no principals", cert.KeyId)
	}
	if _, ok := cert.CriticalOptions["force-command"]; ok {
		return CertResult{}, fmt.Errorf("certificate %q has force-command (meant for less than a terminal)", cert.KeyId)
	}
	// Validity, stretched by ClockSkew; the checker below then sees a time
	// inside it.
	after, before := time.Unix(int64(cert.ValidAfter), 0), time.Unix(int64(cert.ValidBefore), 0)
	if cert.ValidBefore == ssh.CertTimeInfinity {
		before = time.Unix(1<<62, 0)
	}
	if now.Add(ClockSkew).Before(after) {
		return CertResult{}, fmt.Errorf("certificate %q isn't valid until %s", cert.KeyId, after.UTC().Format(time.RFC3339))
	}
	if !now.Add(-ClockSkew).Before(before) {
		return CertResult{}, fmt.Errorf("certificate %q expired at %s", cert.KeyId, before.UTC().Format(time.RFC3339))
	}
	clock := now
	if clock.Before(after) {
		clock = after
	}
	if !clock.Before(before) {
		clock = before.Add(-time.Second)
	}
	if src, ok := cert.CriticalOptions["source-address"]; ok && remote != "" && !matchFrom(strings.Split(src, ","), remote) {
		return CertResult{}, fmt.Errorf("certificate %q may not be used from %s", cert.KeyId, remote)
	}
	if ca.from != nil && remote != "" && !matchFrom(ca.from, remote) {
		return CertResult{}, fmt.Errorf("CA %s's certificates may not be used from %s", ca.Fingerprint, remote)
	}
	checker := &ssh.CertChecker{
		IsUserAuthority:          func(k ssh.PublicKey) bool { return ssh.FingerprintSHA256(k) == ca.Fingerprint },
		SupportedCriticalOptions: []string{"source-address"},
		Clock:                    func() time.Time { return clock },
	}
	// The account's own: a principal it answers to.
	wanted := ca.Principals
	if wanted == nil {
		wanted = []string{account}
	}
	for _, p := range wanted {
		if slices.Contains(cert.ValidPrincipals, p) {
			if err := checker.CheckCert(p, cert); err != nil {
				return CertResult{}, fmt.Errorf("certificate %q: %w", cert.KeyId, err)
			}
			return CertResult{CA: ca, Own: true}, nil
		}
	}
	if err := checker.CheckCert(cert.ValidPrincipals[0], cert); err != nil {
		return CertResult{}, fmt.Errorf("certificate %q: %w", cert.KeyId, err)
	}
	return CertResult{CA: ca}, nil
}

// Expiry is when a certificate stops being valid (zero: never).
func Expiry(cert *ssh.Certificate) time.Time {
	if cert.ValidBefore == ssh.CertTimeInfinity {
		return time.Time{}
	}
	return time.Unix(int64(cert.ValidBefore), 0)
}
