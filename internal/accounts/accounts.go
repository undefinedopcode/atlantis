// Package accounts reads an accounts file, in the format of Rex's login
// server (/etc/rex/accounts.jsonc), and decides which account a caller may
// use.
//
// The file is HuJSON (JSON with comments and trailing commas):
//
//	{
//	  "version": 1,
//	  "accounts": {
//	    "alice": { "principals": ["tailscale:alice@example.com"] },
//	    "*": { "principals": ["tailscale:*"] },
//	  },
//	  "defaults": { "tailscale:alice@example.com": "alice" },
//	}
//
// Each account lists the callers allowed to use it. The account "*" stands
// for any regular account (user ID 1000 or higher, not root) whether or not
// the file names it. Defaults pick the account for a caller who names
// none; the most specific matching default wins, then the first in the
// file.
//
// The rules and messages follow Rex's login server, probed on Rex
// 0.1.0alpha2705.
package accounts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/tailscale/hujson"
)

// Caller is who is connecting, as the listener identified them.
type Caller struct {
	Kind   string   // "peer" (a local user), "tailscale", "ssh" (signed in with a key), "ssh-cert" (with a certificate), "oidc" (through an auth proxy), or "anonymous"
	UID    int      // peer
	Login  string   // tailscale: a person's login name; oidc: the email address
	UserID string   // tailscale: a person's user ID; oidc: the subject
	Node   string   // tailscale: the device's name
	Tags   []string // tailscale: a tagged device's tags ("tag:ci"); a tagged device is not a person
	// ssh: the key's fingerprint (SHA256:…), as ssh-keygen -l prints it.
	Fingerprint string
	// ssh-cert: the certificate's key ID, principals and CA (SHA256:…).
	KeyID          string
	CertPrincipals []string
	CA             string
	// oidc: the groups the token names.
	Groups []string
}

// Display is how refusals name the caller.
func (c Caller) Display() string {
	switch c.Kind {
	case "peer":
		return "uid " + strconv.Itoa(c.UID)
	case "tailscale":
		if len(c.Tags) > 0 || c.Login == "" {
			if c.Node != "" {
				return "tailscale:" + c.Node
			}
			return "tailscale:" + strings.Join(c.Tags, ",")
		}
		return "tailscale:" + c.Login
	case "ssh":
		return "ssh:" + c.Fingerprint
	case "ssh-cert":
		return fmt.Sprintf("certificate %q (%s)", c.KeyID, strings.Join(c.CertPrincipals, ", "))
	case "oidc":
		if c.Login != "" {
			return "oidc:" + c.Login
		}
		return "oidc:sub:" + c.UserID
	}
	return "anonymous"
}

// A selector is one entry of an account's principals (or a defaults key).
type selector struct {
	text string
	kind int // one of the sel* constants
	uid  int // selPeer
	arg  string
}

const (
	selPeer             = iota // peer:UID
	selTailscaleUser           // tailscale:LOGIN (or a user ID)
	selTailscaleTag            // tailscale:tag:NAME
	selTailscaleAny            // tailscale:*
	selTailscaleTags           // tailscale:tag:*
	selIdentified              // identified
	selAnonymous               // anonymous
	selSSHKey                  // ssh:SHA256:… (atlantis's own: a key signed in with)
	selSSHCertPrincipal        // sshcert:NAME (atlantis's own: a certificate principal)
	selSSHCertCA               // sshcert:ca:SHA256:… (anything a CA signed)
	selOIDCEmail               // oidc:EMAIL (atlantis's own: through an auth proxy)
	selOIDCSubject             // oidc:sub:SUBJECT
	selOIDCGroup               // oidc:group:NAME
	selOIDCAny                 // oidc:* (anyone the proxy let through)
)

// specificity orders matching defaults: a login or user ID first, then a
// tag, then a Tailscale wildcard, then identified, then anonymous.
func (s selector) specificity() int {
	switch s.kind {
	case selPeer, selTailscaleUser, selSSHKey, selSSHCertPrincipal, selOIDCEmail, selOIDCSubject:
		return 0
	case selTailscaleTag, selOIDCGroup:
		return 1
	case selTailscaleAny, selTailscaleTags, selSSHCertCA, selOIDCAny:
		return 2
	case selIdentified:
		return 3
	}
	return 4
}

func parseSelector(text string) (selector, error) {
	bad := fmt.Errorf("invalid identity selector %q", text)
	switch {
	case text == "anonymous":
		return selector{text: text, kind: selAnonymous}, nil
	case text == "identified":
		return selector{text: text, kind: selIdentified}, nil
	case strings.HasPrefix(text, "peer:"):
		n, err := strconv.Atoi(text[len("peer:"):])
		if err != nil || n < 0 || strconv.Itoa(n) != text[len("peer:"):] {
			return selector{}, bad
		}
		return selector{text: text, kind: selPeer, uid: n}, nil
	case strings.HasPrefix(text, "ssh:"):
		fp := text[len("ssh:"):]
		if !isFingerprint(fp) {
			return selector{}, bad
		}
		return selector{text: text, kind: selSSHKey, arg: fp}, nil
	case strings.HasPrefix(text, "sshcert:ca:"):
		fp := text[len("sshcert:ca:"):]
		if !isFingerprint(fp) {
			return selector{}, bad
		}
		return selector{text: text, kind: selSSHCertCA, arg: fp}, nil
	case strings.HasPrefix(text, "sshcert:"):
		name := text[len("sshcert:"):]
		if name == "" || strings.ContainsAny(name, "*?, \t") {
			return selector{}, bad
		}
		return selector{text: text, kind: selSSHCertPrincipal, arg: name}, nil
	case text == "oidc:*":
		return selector{text: text, kind: selOIDCAny}, nil
	case strings.HasPrefix(text, "oidc:sub:"), strings.HasPrefix(text, "oidc:group:"):
		kind, arg := selOIDCSubject, text[len("oidc:sub:"):]
		if strings.HasPrefix(text, "oidc:group:") {
			kind, arg = selOIDCGroup, text[len("oidc:group:"):]
		}
		if arg == "" || strings.ContainsAny(arg, "*\t") {
			return selector{}, bad
		}
		return selector{text: text, kind: kind, arg: arg}, nil
	case strings.HasPrefix(text, "oidc:"):
		email := text[len("oidc:"):]
		if !strings.Contains(email, "@") || strings.ContainsAny(email, "* \t") {
			return selector{}, bad
		}
		return selector{text: text, kind: selOIDCEmail, arg: email}, nil
	case text == "tailscale:*":
		return selector{text: text, kind: selTailscaleAny}, nil
	case text == "tailscale:tag:*":
		return selector{text: text, kind: selTailscaleTags}, nil
	case strings.HasPrefix(text, "tailscale:tag:"):
		name := text[len("tailscale:tag:"):]
		if name == "" || strings.ContainsAny(name, "* \t") {
			return selector{}, bad
		}
		return selector{text: text, kind: selTailscaleTag, arg: "tag:" + name}, nil
	case strings.HasPrefix(text, "tailscale:"):
		login := text[len("tailscale:"):]
		if login == "" || strings.ContainsAny(login, "* \t") {
			return selector{}, bad
		}
		return selector{text: text, kind: selTailscaleUser, arg: login}, nil
	}
	return selector{}, bad
}

func (s selector) matches(c Caller) bool {
	person := c.Kind == "tailscale" && len(c.Tags) == 0
	switch s.kind {
	case selAnonymous:
		return c.Kind == "anonymous"
	case selIdentified:
		return c.Kind != "anonymous"
	case selPeer:
		return c.Kind == "peer" && c.UID == s.uid
	case selTailscaleAny:
		return person
	case selTailscaleTags:
		return c.Kind == "tailscale" && len(c.Tags) > 0
	case selTailscaleTag:
		return c.Kind == "tailscale" && slices.Contains(c.Tags, s.arg)
	case selSSHKey:
		return c.Kind == "ssh" && c.Fingerprint == s.arg
	case selSSHCertPrincipal:
		return c.Kind == "ssh-cert" && slices.Contains(c.CertPrincipals, s.arg)
	case selSSHCertCA:
		return c.Kind == "ssh-cert" && c.CA == s.arg
	case selOIDCEmail:
		return c.Kind == "oidc" && c.Login != "" && strings.EqualFold(c.Login, s.arg)
	case selOIDCSubject:
		return c.Kind == "oidc" && c.UserID == s.arg
	case selOIDCGroup:
		return c.Kind == "oidc" && slices.Contains(c.Groups, s.arg)
	case selOIDCAny:
		return c.Kind == "oidc"
	case selTailscaleUser:
		// A tagged device never matches a person's login.
		return person && (strings.EqualFold(c.Login, s.arg) || c.UserID != "" && c.UserID == s.arg)
	}
	return false
}

type account struct {
	name       string
	principals []selector
}

func (a *account) allows(c Caller) bool {
	for _, s := range a.principals {
		if s.matches(c) {
			return true
		}
	}
	return false
}

type fallback struct {
	sel     selector
	account string
}

// Policy is a loaded accounts file.
type Policy struct {
	Path     string
	accounts map[string]*account // by name, without "*"
	any      *account            // "*", if listed
	defaults []fallback          // in file order
}

// Load reads and checks an accounts file.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("load %q: %w", path, err)
	}
	p, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("load %q: %w", path, err)
	}
	p.Path = path
	return p, nil
}

// Parse checks an accounts file's contents.
func Parse(data []byte) (*Policy, error) {
	std, err := hujson.Standardize(data)
	if err != nil {
		return nil, err
	}
	var file struct {
		Version  int                        `json:"version"`
		Accounts map[string]json.RawMessage `json:"accounts"`
		Defaults orderedStrings             `json:"defaults"`
	}
	if err := strictDecode(std, &file); err != nil {
		return nil, err
	}
	if file.Version != 1 {
		return nil, fmt.Errorf("version must be 1 (got %d)", file.Version)
	}
	p := &Policy{accounts: map[string]*account{}}
	for name, raw := range file.Accounts {
		var entry struct {
			Principals []string `json:"principals"`
		}
		if err := strictDecode(raw, &entry); err != nil {
			return nil, fmt.Errorf("account %q: %w", name, err)
		}
		if name == "" {
			return nil, errors.New(`an account name is empty`)
		}
		a := &account{name: name}
		for _, text := range entry.Principals {
			s, err := parseSelector(text)
			if err != nil {
				return nil, fmt.Errorf("account %q: %w", name, err)
			}
			if name == "*" && s.kind == selAnonymous {
				return nil, fmt.Errorf("account %q: principal key %q is not allowed", name, text)
			}
			a.principals = append(a.principals, s)
		}
		if name == "*" {
			p.any = a
		} else {
			p.accounts[name] = a
		}
	}
	for _, kv := range file.Defaults {
		s, err := parseSelector(kv[0])
		if err != nil {
			return nil, fmt.Errorf("defaults key %q: %w", kv[0], err)
		}
		if p.accounts[kv[1]] == nil {
			return nil, fmt.Errorf("defaults key %q: account %q must be named in accounts", kv[0], kv[1])
		}
		p.defaults = append(p.defaults, fallback{s, kv[1]})
	}
	return p, nil
}

func strictDecode(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

// orderedStrings is a JSON object of strings, kept in file order.
type orderedStrings [][2]string

func (o *orderedStrings) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return errors.New("defaults must be an object")
	}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return err
		}
		var v string
		if err := d.Decode(&v); err != nil {
			return fmt.Errorf("defaults key %q: %w", t, err)
		}
		*o = append(*o, [2]string{t.(string), v})
	}
	return nil
}

// Refusal says why a caller can't use an account; it is the HTTP reply.
type Refusal struct {
	Status     int      `json:"-"`
	Message    string   `json:"error"`
	Code       string   `json:"code"`
	Methods    []string `json:"methods,omitempty"` // atlantis's own: ways to sign in that might be let in
	Accounts   []string `json:"accounts,omitempty"`
	AnyRegular bool     `json:"any_regular_account,omitempty"`
}

func (r *Refusal) Error() string { return r.Message }

// Write sends the refusal as Rex's login server does: its status, with
// {error, code} as JSON.
func (r *Refusal) Write(w http.ResponseWriter) {
	b, _ := json.Marshal(r)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(r.Status)
	w.Write(append(b, '\n'))
}

// Refuse makes a refusal.
func Refuse(status int, code, format string, a ...any) *Refusal {
	return &Refusal{Status: status, Code: code, Message: fmt.Sprintf(format, a...)}
}

// User is an operating system account, as Lookup finds it.
type User struct {
	Name string
	UID  int
}

// Lookup finds an account by name; found is false if there is none.
type Lookup func(name string) (u User, found bool)

// Choose picks the account a caller uses: the one it asked for (empty:
// none), else its default, else the only one it may use.
func (p *Policy) Choose(c Caller, requested string, lookup Lookup) (string, *Refusal) {
	if requested != "" {
		return requested, p.permit(c, requested, lookup)
	}
	best := -1
	for i, d := range p.defaults {
		if d.sel.matches(c) && (best < 0 || d.sel.specificity() < p.defaults[best].sel.specificity()) {
			best = i
		}
	}
	if best >= 0 {
		name := p.defaults[best].account
		return name, p.permit(c, name, lookup)
	}
	var allowed []string
	for name, a := range p.accounts {
		if a.allows(c) && !(name == "root" && c.Kind == "anonymous") {
			allowed = append(allowed, name)
		}
	}
	slices.Sort(allowed)
	anyOK := p.any != nil && p.any.allows(c)
	switch {
	case len(allowed) == 0 && !anyOK:
		if c.Kind == "anonymous" {
			return "", Refuse(http.StatusForbidden, "account_not_listed", "anonymous callers are not in the account policy")
		}
		return "", Refuse(http.StatusForbidden, "account_not_listed", "%s is not in the account policy", c.Display())
	case len(allowed) == 1 && !anyOK:
		return allowed[0], p.permit(c, allowed[0], lookup)
	}
	msg := "choose an account: " + strings.Join(allowed, ", ")
	if anyOK {
		msg += " or any regular account by name"
	}
	r := Refuse(http.StatusBadRequest, "account_required", "%s", msg)
	r.Accounts, r.AnyRegular = allowed, anyOK
	return "", r
}

// permit checks that a caller may use the named account, and that it
// exists.
func (p *Policy) permit(c Caller, name string, lookup Lookup) *Refusal {
	no := Refuse(http.StatusForbidden, "account_not_permitted", "%s may not act as %s", c.Display(), name)
	if name == "root" && c.Kind == "anonymous" {
		return no
	}
	if a := p.accounts[name]; a != nil && a.allows(c) {
		if _, found := lookup(name); !found {
			return Refuse(http.StatusBadRequest, "account_unknown", "no account named %s", name)
		}
		return nil
	}
	if p.any != nil && p.any.allows(c) {
		u, found := lookup(name)
		if !found {
			return Refuse(http.StatusBadRequest, "account_unknown", "no account named %s", name)
		}
		if u.UID >= 1000 && name != "root" {
			return nil
		}
	}
	return no
}

// Requested is the account a WebSocket request asks for: the name in a
// rex.as.ACCOUNT subprotocol, offered beside the protocol itself. More
// than one is refused.
func Requested(r *http.Request) (string, *Refusal) {
	var names []string
	for _, v := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			if name, ok := strings.CutPrefix(strings.TrimSpace(p), "rex.as."); ok && name != "" {
				names = append(names, name)
			}
		}
	}
	switch len(names) {
	case 0:
		return "", nil
	case 1:
		return names[0], nil
	}
	return "", Refuse(http.StatusBadRequest, "account_token_duplicate", "more than one rex.as. subprotocol was offered")
}

// isFingerprint: SHA256: and the base64 of a SHA-256, unpadded (43
// characters), as ssh-keygen -l prints a key's.
func isFingerprint(s string) bool {
	b64, ok := strings.CutPrefix(s, "SHA256:")
	return ok && len(b64) == 43 && strings.Trim(b64, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") == ""
}

// NamesCert says whether any account lists a certificate caller (by a
// principal of its certificate, or its CA) among its principals: only
// then may a certificate that isn't the account's own sign in.
func (p *Policy) NamesCert(c Caller) bool {
	all := []*account{p.any}
	for _, a := range p.accounts {
		all = append(all, a)
	}
	for _, a := range all {
		if a == nil {
			continue
		}
		for _, s := range a.principals {
			if (s.kind == selSSHCertPrincipal || s.kind == selSSHCertCA) && s.matches(c) {
				return true
			}
		}
	}
	return false
}

// NamesKey says whether any account lists this key (ssh:SHA256:…) among
// its principals: only then may the key sign in through the file.
func (p *Policy) NamesKey(fingerprint string) bool {
	all := []*account{p.any}
	for _, a := range p.accounts {
		all = append(all, a)
	}
	for _, a := range all {
		if a == nil {
			continue
		}
		for _, s := range a.principals {
			if s.kind == selSSHKey && s.arg == fingerprint {
				return true
			}
		}
	}
	return false
}

// NamesAnyKey says whether any account lists an ssh key or certificate.
func (p *Policy) NamesAnyKey() bool {
	all := []*account{p.any}
	for _, a := range p.accounts {
		all = append(all, a)
	}
	for _, a := range all {
		if a == nil {
			continue
		}
		for _, s := range a.principals {
			if s.kind == selSSHKey || s.kind == selSSHCertPrincipal || s.kind == selSSHCertCA {
				return true
			}
		}
	}
	return false
}

// Who lists the principals that may use an account (its user ID decides
// whether "*" covers it), in file order: the named entry's, then "*"'s.
func (p *Policy) Who(name string, uid int) []string {
	var out []string
	if a := p.accounts[name]; a != nil {
		for _, s := range a.principals {
			out = append(out, s.text)
		}
	}
	if p.any != nil && uid >= 1000 && name != "root" {
		for _, s := range p.any.principals {
			out = append(out, s.text)
		}
	}
	return out
}
