// Package sshauth signs a caller in with an SSH key, over http(s): the
// server hands out a one-time challenge, the client signs it with its key
// (through ssh-agent), and a good signature from an allowed key gets a
// token that the client's WebSocket connections carry
// (Authorization: Bearer).
//
// The format is atlantis's own, version 1, until Rex publishes one:
//
//	POST /api/auth/ssh/challenge  →  {version, challenge, namespace, host_id, expires_in}
//	POST /api/auth/ssh/login      {version, challenge, public_key, signature}
//	                              →  {token, expires_in, fingerprint}
//
// The client signs Message(challenge, host_id) as OpenSSH's SSHSIG does
// (ssh-keygen -Y sign -n rex-auth@atlantis): Namespace keeps a signature
// made here from being any use elsewhere, and the reverse. `signature` is
// the SSHSIG blob, base64, unarmored.
package sshauth

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	Version   = 1
	Namespace = "rex-auth@atlantis"
	// ChallengeLife is how long a challenge can be answered.
	ChallengeLife = 30 * time.Second
	// TokenLife is how long a sign-in lasts.
	TokenLife = 12 * time.Hour
	// maxChallenges outstanding at once: a flood of requests can't grow
	// memory without limit.
	maxChallenges = 1024
)

// Message is what a client signs: the challenge, for this server.
func Message(challenge, hostID string) []byte {
	return []byte("atlantis ssh sign-in v1\n" + hostID + "\n" + challenge + "\n")
}

// sshString is SSH's string encoding: a length, then the bytes.
func sshString(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	copy(out[4:], b)
	return out
}

// SignedData is what an SSHSIG signature covers, for a message hashed with
// SHA-512.
func SignedData(namespace string, message []byte) []byte {
	h := sha512.Sum512(message)
	var b bytes.Buffer
	b.WriteString("SSHSIG")
	b.Write(sshString([]byte(namespace)))
	b.Write(sshString(nil)) // reserved
	b.Write(sshString([]byte("sha512")))
	b.Write(sshString(h[:]))
	return b.Bytes()
}

// Signature is a parsed SSHSIG blob.
type Signature struct {
	Key       ssh.PublicKey
	Namespace string
	HashAlg   string
	Sig       *ssh.Signature
}

// ParseSignature reads an SSHSIG blob (not armored).
func ParseSignature(blob []byte) (*Signature, error) {
	if !bytes.HasPrefix(blob, []byte("SSHSIG")) {
		return nil, errors.New("not an SSHSIG signature")
	}
	var w struct {
		Version   uint32
		PublicKey []byte
		Namespace string
		Reserved  string
		HashAlg   string
		Signature []byte
	}
	if err := ssh.Unmarshal(blob[6:], &w); err != nil {
		return nil, fmt.Errorf("SSHSIG signature: %w", err)
	}
	if w.Version != 1 {
		return nil, fmt.Errorf("SSHSIG version %d", w.Version)
	}
	key, err := ssh.ParsePublicKey(w.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("SSHSIG public key: %w", err)
	}
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(w.Signature, sig); err != nil {
		return nil, fmt.Errorf("SSHSIG signature: %w", err)
	}
	return &Signature{Key: key, Namespace: w.Namespace, HashAlg: w.HashAlg, Sig: sig}, nil
}

// MarshalSignature makes an SSHSIG blob from an agent's signature over
// SignedData(namespace, message).
func MarshalSignature(key ssh.PublicKey, namespace string, sig *ssh.Signature) []byte {
	var b bytes.Buffer
	b.WriteString("SSHSIG")
	binary.Write(&b, binary.BigEndian, uint32(1))
	b.Write(sshString(key.Marshal()))
	b.Write(sshString([]byte(namespace)))
	b.Write(sshString(nil))
	b.Write(sshString([]byte("sha512")))
	b.Write(sshString(ssh.Marshal(sig)))
	return b.Bytes()
}

// Verify checks an SSHSIG blob over message, made in Namespace with SHA-512
// (or SHA-256), and says whose key made it.
func Verify(blob, message []byte) (ssh.PublicKey, error) {
	s, err := ParseSignature(blob)
	if err != nil {
		return nil, err
	}
	if s.Namespace != Namespace {
		return nil, fmt.Errorf("the signature is for %q, not %q", s.Namespace, Namespace)
	}
	var h []byte
	switch s.HashAlg {
	case "sha512":
		sum := sha512.Sum512(message)
		h = sum[:]
	case "sha256":
		sum := sha256.Sum256(message)
		h = sum[:]
	default:
		return nil, fmt.Errorf("unknown hash %q", s.HashAlg)
	}
	var data bytes.Buffer
	data.WriteString("SSHSIG")
	data.Write(sshString([]byte(s.Namespace)))
	data.Write(sshString(nil))
	data.Write(sshString([]byte(s.HashAlg)))
	data.Write(sshString(h))
	// An RSA key's signature must be SHA-2, as OpenSSH requires.
	keyType := s.Key.Type()
	if c, ok := s.Key.(*ssh.Certificate); ok {
		keyType = c.Key.Type()
	}
	if keyType == ssh.KeyAlgoRSA && s.Sig.Format == ssh.KeyAlgoRSA {
		return nil, errors.New("an ssh-rsa (SHA-1) signature: sign with rsa-sha2-256 or rsa-sha2-512")
	}
	if err := s.Key.Verify(data.Bytes(), s.Sig); err != nil {
		return nil, fmt.Errorf("the signature doesn't match: %w", err)
	}
	return s.Key, nil
}

// ---- Allowed keys. --------------------------------------------------------

// Key is one allowed key, from an authorized_keys file.
type Key struct {
	Key         ssh.PublicKey
	Fingerprint string // SHA256:…, as ssh-keygen -l prints it
	Comment     string
	from        []string  // from="…" patterns; nil: anywhere
	expires     time.Time // expiry-time="…"; zero: never
}

// Allows says whether the key may sign in from this address, now.
func (k Key) Allows(remote string, now time.Time) error {
	if !k.expires.IsZero() && now.After(k.expires) {
		return fmt.Errorf("key %s expired at %s", k.Fingerprint, k.expires.Format(time.RFC3339))
	}
	if k.from != nil && !matchFrom(k.from, remote) {
		return fmt.Errorf("key %s may not sign in from %s", k.Fingerprint, remote)
	}
	return nil
}

// Keys is an authorized_keys file's keys.
type Keys struct {
	Path    string
	Exists  bool
	ByFP    map[string]Key
	CAs     CAs      // cert-authority lines: CAs whose certificates may sign in
	Skipped []string // why lines were left out
}

// LoadKeys reads an authorized_keys file. A missing file is no keys.
// Lines whose options restrict the key (command=, restrict, no-pty, …)
// are left out: such a key is meant for less than a terminal.
// cert-authority lines are CAs (principals= says which certificate
// principals are the account; by default its name).
func LoadKeys(path string) (*Keys, error) {
	k := &Keys{Path: path, ByFP: map[string]Key{}, CAs: CAs{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return k, nil
	}
	if err != nil {
		return nil, err
	}
	k.Exists = true
	for n, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pub, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, n+1, err)
		}
		key := Key{Key: pub, Fingerprint: ssh.FingerprintSHA256(pub), Comment: comment}
		if slices.ContainsFunc(options, func(o string) bool { return strings.EqualFold(o, "cert-authority") }) {
			var skip string
			for _, o := range options {
				name, _, _ := strings.Cut(o, "=")
				switch strings.ToLower(name) {
				case "command", "restrict", "no-pty", "tunnel", "permitopen", "permitlisten":
					skip = "restricted by " + name + "= (meant for less than a terminal)"
				}
			}
			ca, err := newCA(pub, comment, options, fmt.Sprintf("%s:%d", path, n+1))
			if err == nil && skip == "" {
				k.CAs[ca.Fingerprint] = ca
			} else if skip == "" {
				skip = err.Error()
			}
			if skip != "" {
				k.Skipped = append(k.Skipped, fmt.Sprintf("%s:%d: CA %s: %s", path, n+1, key.Fingerprint, skip))
			}
			continue
		}
		if _, ok := pub.(*ssh.Certificate); ok {
			k.Skipped = append(k.Skipped, fmt.Sprintf("%s:%d: %s: a certificate (list its CA as cert-authority)", path, n+1, key.Fingerprint))
			continue
		}
		var skip string
		for _, o := range options {
			name, value, _ := strings.Cut(o, "=")
			value = strings.Trim(value, `"`)
			switch strings.ToLower(name) {
			case "from":
				key.from = strings.Split(value, ",")
			case "expiry-time":
				t, err := parseExpiry(value)
				if err != nil {
					return nil, fmt.Errorf("%s:%d: expiry-time %q: %w", path, n+1, value, err)
				}
				key.expires = t
			case "command", "restrict", "no-pty", "principals", "tunnel", "permitopen", "permitlisten":
				skip = "restricted by " + name + "= (meant for less than a terminal)"
			}
		}
		if skip != "" {
			k.Skipped = append(k.Skipped, fmt.Sprintf("%s:%d: %s: %s", path, n+1, key.Fingerprint, skip))
			continue
		}
		k.ByFP[key.Fingerprint] = key
	}
	return k, nil
}

func parseExpiry(v string) (time.Time, error) {
	for _, layout := range []string{"20060102", "200601021504", "20060102150405"} {
		if len(v) == len(layout) {
			return time.ParseInLocation(layout, v, time.Local)
		}
	}
	return time.Time{}, errors.New("want YYYYMMDD[HHMM[SS]]")
}

// matchFrom checks an address against from= patterns: addresses, CIDR
// blocks and * ? globs over the address, each negated with a leading !.
// Host names aren't looked up, so they never match.
func matchFrom(patterns []string, remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	matched := false
	for _, p := range patterns {
		neg := strings.HasPrefix(p, "!")
		p = strings.TrimPrefix(p, "!")
		hit := false
		if _, block, err := net.ParseCIDR(p); err == nil {
			hit = ip != nil && block.Contains(ip)
		} else if pip := net.ParseIP(p); pip != nil {
			hit = ip != nil && pip.Equal(ip)
		} else {
			hit = glob(p, host)
		}
		if hit && neg {
			return false
		}
		matched = matched || hit
	}
	return matched
}

func glob(pattern, s string) bool {
	if pattern == "" {
		return s == ""
	}
	switch pattern[0] {
	case '*':
		for i := 0; i <= len(s); i++ {
			if glob(pattern[1:], s[i:]) {
				return true
			}
		}
		return false
	case '?':
		return s != "" && glob(pattern[1:], s[1:])
	}
	return s != "" && s[0] == pattern[0] && glob(pattern[1:], s[1:])
}

// ---- Challenges and tokens. -----------------------------------------------

func secret() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// Challenges are outstanding challenges: each works once, briefly.
type Challenges struct {
	mu sync.Mutex
	m  map[string]time.Time
}

// New hands out a challenge, or "" if too many are outstanding.
func (c *Challenges) New() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]time.Time{}
	}
	now := time.Now()
	for k, t := range c.m {
		if now.After(t) {
			delete(c.m, k)
		}
	}
	if len(c.m) >= maxChallenges {
		return ""
	}
	ch := secret()
	c.m[ch] = now.Add(ChallengeLife)
	return ch
}

// Take uses a challenge up: true if it was handed out and is still good.
func (c *Challenges) Take(ch string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.m[ch]
	delete(c.m, ch)
	return ok && time.Now().Before(t)
}

// NewToken makes a sign-in token.
func NewToken() string { return secret() }
