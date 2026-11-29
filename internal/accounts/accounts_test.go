package accounts

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

// The users of the machine these tests pretend to be on.
var users = map[string]User{"root": {"root", 0}, "daemon": {"daemon", 2}, "sys5": {"sys5", 500},
	"alice": {"alice", 1000}, "bob": {"bob", 1001}, "carol": {"carol", 1002}}

func lookup(name string) (User, bool) { u, ok := users[name]; return u, ok }

var (
	anon  = Caller{Kind: "anonymous"}
	bob   = Caller{Kind: "peer", UID: 1001}
	carol = Caller{Kind: "peer", UID: 1002}
	ts    = Caller{Kind: "tailscale", Login: "alice@example.com", UserID: "123", Node: "laptop"}
	ci    = Caller{Kind: "tailscale", Node: "runner", Tags: []string{"tag:ci"}}
)

func mustParse(t *testing.T, src string) *Policy {
	t.Helper()
	p, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("parse %s: %v", src, err)
	}
	return p
}

// Load errors, as Rex's login server words them.
func TestParseErrors(t *testing.T) {
	for _, tc := range []struct{ src, err string }{
		{`{}`, "version must be 1 (got 0)"},
		{`{"version": 2, "accounts": {}}`, "version must be 1 (got 2)"},
		{`{"version": 1, "extra": 1}`, `unknown field "extra"`},
		{`{"version": 1, "accounts": {"alice": {"principals": ["anonymous"], "extra": 1}}}`, `account "alice": json: unknown field "extra"`},
		{`{"version": 1, "accounts": {"*": {"principals": ["anonymous"]}}}`, `account "*": principal key "anonymous" is not allowed`},
		{`{"version": 1, "accounts": {"alice": {"principals": ["identified"]}}, "defaults": {"anonymous": "bob"}}`,
			`defaults key "anonymous": account "bob" must be named in accounts`},
		{`{"version": 1, "accounts": {"*": {"principals": ["identified"]}}, "defaults": {"anonymous": "*"}}`,
			`defaults key "anonymous": account "*" must be named in accounts`},
		{`{"version": 1, "accounts": {"alice": {"principals": ["identified"]}}, "defaults": {"x": "alice"}}`,
			`defaults key "x": invalid identity selector "x"`},
	} {
		_, err := Parse([]byte(tc.src))
		if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: got %v, want %q", tc.src, err, tc.err)
		}
	}
}

func TestSelectors(t *testing.T) {
	good := []string{"peer:1000", "peer:0", "tailscale:*", "tailscale:tag:*", "tailscale:tag:ci", "tailscale:a@b.c",
		"tailscale:Alice@B.c", "tailscale:12345", "tailscale:alice", "identified", "anonymous",
		"oidc:*", "oidc:a@b.c", "oidc:sub:1234", "oidc:group:eng", "oidc:group:Platform Team"}
	bad := []string{"peer:-1", "peer:*", "peer:", "peer:01", "TAILSCALE:x@y", "tailscale:", "tailscale:tag:", "Anonymous",
		"unix:1000", "windows_peer:S-1", "*", "", "oidc:", "oidc:alice", "oidc:*@corp.com", "oidc:group:", "oidc:sub:"}
	for _, s := range good {
		if _, err := parseSelector(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range bad {
		if _, err := parseSelector(s); err == nil || err.Error() != `invalid identity selector "`+s+`"` {
			t.Errorf("%q: got %v", s, err)
		}
	}
	// HuJSON: comments, trailing commas; no accounts at all is fine.
	mustParse(t, "// none\n{ \"version\": 1, }")
	mustParse(t, `{"version": 1, "accounts": {"alice": {"principals": []}}}`)
}

func TestMatching(t *testing.T) {
	sso := Caller{Kind: "oidc", Login: "alice@example.com", UserID: "u-1", Groups: []string{"eng"}}
	for _, tc := range []struct {
		sel  string
		c    Caller
		want bool
	}{
		{"anonymous", anon, true}, {"anonymous", bob, false},
		{"identified", anon, false}, {"identified", bob, true}, {"identified", ts, true}, {"identified", ci, true},
		{"peer:1001", bob, true}, {"peer:1001", carol, false},
		{"tailscale:*", ts, true}, {"tailscale:*", ci, false}, {"tailscale:*", bob, false},
		{"tailscale:tag:*", ci, true}, {"tailscale:tag:*", ts, false},
		{"tailscale:tag:ci", ci, true}, {"tailscale:tag:prod", ci, false},
		{"tailscale:alice@example.com", ts, true}, {"tailscale:ALICE@example.com", ts, true},
		{"tailscale:123", ts, true}, {"tailscale:bob@example.com", ts, false},
		{"oidc:Alice@Example.com", sso, true}, {"oidc:bob@example.com", sso, false}, {"oidc:alice@example.com", ts, false},
		{"oidc:sub:u-1", sso, true}, {"oidc:group:eng", sso, true}, {"oidc:group:ops", sso, false},
		{"oidc:*", sso, true}, {"oidc:*", ts, false}, {"identified", sso, true},
		{"oidc:alice@example.com", Caller{Kind: "oidc", UserID: "u-2"}, false},
		// A tagged device never matches a person's login.
		{"tailscale:alice@example.com", Caller{Kind: "tailscale", Login: "alice@example.com", Tags: []string{"tag:ci"}}, false},
	} {
		s, err := parseSelector(tc.sel)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.matches(tc.c); got != tc.want {
			t.Errorf("%s matches %+v: %v, want %v", tc.sel, tc.c, got, tc.want)
		}
	}
}

// Each case is a reply of Rex's login server (0.1.0alpha2705).
func TestChoose(t *testing.T) {
	type want struct {
		account, code string
		status        int
		msg           string
	}
	cases := []struct {
		file      string
		c         Caller
		requested string
		want
	}{
		{`{"version":1,"accounts":{"alice":{"principals":["anonymous"]}}}`, anon, "", want{account: "alice"}},
		{`{"version":1,"accounts":{"alice":{"principals":["anonymous"]}}}`, anon, "alice", want{account: "alice"}},
		{`{"version":1,"accounts":{"alice":{"principals":["anonymous"]}}}`, anon, "bob",
			want{code: "account_not_permitted", status: 403, msg: "anonymous may not act as bob"}},
		{`{"version":1,"accounts":{"alice":{"principals":["anonymous"]}}}`, anon, "nosuch",
			want{code: "account_not_permitted", status: 403, msg: "anonymous may not act as nosuch"}},
		{`{"version":1,"accounts":{"ghost":{"principals":["anonymous"]}}}`, anon, "ghost",
			want{code: "account_unknown", status: 400, msg: "no account named ghost"}},
		{`{"version":1,"accounts":{"alice":{"principals":["anonymous"]},"bob":{"principals":["anonymous"]}}}`, anon, "",
			want{code: "account_required", status: 400, msg: "choose an account: alice, bob"}},
		{`{"version":1,"accounts":{"alice":{"principals":["anonymous"]},"bob":{"principals":["anonymous"]}}}`, anon, "bob", want{account: "bob"}},
		{`{"version":1,"accounts":{"alice":{"principals":["anonymous"]},"bob":{"principals":["identified","anonymous"]}},"defaults":{"anonymous":"bob","identified":"alice"}}`,
			anon, "", want{account: "bob"}},
		{`{"version":1,"accounts":{"alice":{"principals":["anonymous"]},"bob":{"principals":["identified"]}},"defaults":{"anonymous":"bob"}}`,
			anon, "", want{code: "account_not_permitted", status: 403, msg: "anonymous may not act as bob"}},
		{`{"version":1,"accounts":{"alice":{"principals":["identified"]}}}`, anon, "",
			want{code: "account_not_listed", status: 403, msg: "anonymous callers are not in the account policy"}},
		{`{"version":1,"accounts":{}}`, anon, "", want{code: "account_not_listed", status: 403, msg: "anonymous callers are not in the account policy"}},
		{`{"version":1,"accounts":{"alice":{"principals":["anonymous"]}}}`, bob, "",
			want{code: "account_not_listed", status: 403, msg: "uid 1001 is not in the account policy"}},
		{`{"version":1,"accounts":{"alice":{"principals":["peer:1001"]},"carol":{"principals":["identified"]}}}`, bob, "",
			want{code: "account_required", status: 400, msg: "choose an account: alice, carol"}},
		{`{"version":1,"accounts":{"alice":{"principals":["peer:1001"]},"carol":{"principals":["identified"]}}}`, carol, "", want{account: "carol"}},
		{`{"version":1,"accounts":{"alice":{"principals":["peer:1001"]},"carol":{"principals":["identified"]}}}`, carol, "alice",
			want{code: "account_not_permitted", status: 403, msg: "uid 1002 may not act as alice"}},
		// Root and system accounts only by name; anonymous never root.
		{`{"version":1,"accounts":{"*":{"principals":["identified"]},"sys5":{"principals":["anonymous"]},"root":{"principals":["anonymous"]}}}`,
			anon, "root", want{code: "account_not_permitted", status: 403, msg: "anonymous may not act as root"}},
		{`{"version":1,"accounts":{"*":{"principals":["identified"]},"sys5":{"principals":["anonymous"]},"root":{"principals":["anonymous"]}}}`,
			anon, "sys5", want{account: "sys5"}},
		{`{"version":1,"accounts":{"*":{"principals":["identified"]}}}`, bob, "",
			want{code: "account_required", status: 400, msg: "choose an account:  or any regular account by name"}},
		{`{"version":1,"accounts":{"*":{"principals":["identified"]}}}`, bob, "alice", want{account: "alice"}},
		{`{"version":1,"accounts":{"*":{"principals":["identified"]}}}`, bob, "root",
			want{code: "account_not_permitted", status: 403, msg: "uid 1001 may not act as root"}},
		{`{"version":1,"accounts":{"*":{"principals":["identified"]}}}`, bob, "daemon",
			want{code: "account_not_permitted", status: 403, msg: "uid 1001 may not act as daemon"}},
		{`{"version":1,"accounts":{"*":{"principals":["identified"]}}}`, bob, "nosuch",
			want{code: "account_unknown", status: 400, msg: "no account named nosuch"}},
		{`{"version":1,"accounts":{"*":{"principals":["identified"]},"alice":{"principals":["peer:1001"]}}}`, bob, "",
			want{code: "account_required", status: 400, msg: "choose an account: alice or any regular account by name"}},
		// The most specific default wins, whatever the order.
		{`{"version":1,"accounts":{"alice":{"principals":["identified"]},"bob":{"principals":["identified"]},"carol":{"principals":["identified"]}},"defaults":{"identified":"alice","peer:1002":"carol","peer:1001":"bob"}}`,
			bob, "", want{account: "bob"}},
		{`{"version":1,"accounts":{"alice":{"principals":["identified"]},"bob":{"principals":["identified"]},"carol":{"principals":["identified"]}},"defaults":{"identified":"alice","peer:1002":"carol","peer:1001":"bob"}}`,
			carol, "", want{account: "carol"}},
		{`{"version":1,"accounts":{"alice":{"principals":["identified"]},"bob":{"principals":["identified"]}},"defaults":{"identified":"alice","peer:1001":"bob"}}`,
			Caller{Kind: "peer", UID: 1000}, "", want{account: "alice"}},
		// Ties: the first in the file.
		{`{"version":1,"accounts":{"alice":{"principals":["tailscale:*","tailscale:tag:*"]},"bob":{"principals":["identified"]}},"defaults":{"tailscale:tag:*":"bob","tailscale:*":"alice"}}`,
			ts, "", want{account: "alice"}},
		{`{"version":1,"accounts":{"alice":{"principals":["tailscale:alice@example.com"]},"bob":{"principals":["tailscale:tag:ci"]}}}`, ci, "", want{account: "bob"}},
		{`{"version":1,"accounts":{"alice":{"principals":["tailscale:alice@example.com"]}}}`, ci, "",
			want{code: "account_not_listed", status: 403, msg: "tailscale:runner is not in the account policy"}},
	}
	for _, tc := range cases {
		p := mustParse(t, tc.file)
		got, r := p.Choose(tc.c, tc.requested, lookup)
		switch {
		case tc.code == "" && r != nil:
			t.Errorf("%s as %s asking %q: refused: %v", tc.file, tc.c.Display(), tc.requested, r)
		case tc.code == "" && got != tc.account:
			t.Errorf("%s as %s asking %q: %q, want %q", tc.file, tc.c.Display(), tc.requested, got, tc.account)
		case tc.code != "" && (r == nil || r.Code != tc.code || r.Status != tc.status || r.Message != tc.msg):
			t.Errorf("%s as %s asking %q: got %q %+v, want %s %d %q", tc.file, tc.c.Display(), tc.requested, got, r, tc.code, tc.status, tc.msg)
		}
	}
	// account_required lists what the caller may choose.
	p := mustParse(t, `{"version":1,"accounts":{"*":{"principals":["identified"]},"bob":{"principals":["identified"]},"alice":{"principals":["identified"]}}}`)
	if _, r := p.Choose(bob, "", lookup); r == nil || !slices.Equal(r.Accounts, []string{"alice", "bob"}) || !r.AnyRegular {
		t.Errorf("account_required: %+v", r)
	}
}

func TestRequested(t *testing.T) {
	for _, tc := range []struct {
		header []string
		want   string
		code   string
	}{
		{nil, "", ""},
		{[]string{"rex.control.v1"}, "", ""},
		{[]string{"rex.control.v1,rex.as.someone"}, "someone", ""},
		{[]string{"rex.control.v1, rex.as.alice"}, "alice", ""},
		{[]string{"rex.control.v1", "rex.as.alice"}, "alice", ""},
		{[]string{"rex.control.v1, rex.as."}, "", ""},
		{[]string{"rex.control.v1, rex.as.a, rex.as.b"}, "", "account_token_duplicate"},
	} {
		r, _ := http.NewRequest("GET", "http://x/api/control", nil)
		for _, h := range tc.header {
			r.Header.Add("Sec-WebSocket-Protocol", h)
		}
		got, ref := Requested(r)
		if got != tc.want || (ref == nil) != (tc.code == "") || ref != nil && (ref.Code != tc.code || ref.Status != 400) {
			t.Errorf("%q: %q %+v", tc.header, got, ref)
		}
	}
}
