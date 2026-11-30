package client

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/textproto"
	"os"
	"os/exec"
	"strings"
	"time"
)

// AuthCommandEnv names a command that gets a server's sign-in for an
// identity-aware proxy in front of it (Cloudflare Access, Pomerium,
// oauth2-proxy): run by the shell, with ATLANTIS_SERVER set to the server's
// http(s) address, it prints the headers every connection carries, one
// "Name: value" per line (a line without a name is a bearer token). For
// Cloudflare Access:
//
//	ATLANTIS_AUTH_COMMAND='echo "cf-access-token: $(cloudflared access token -app=$ATLANTIS_SERVER)"'
const AuthCommandEnv = "ATLANTIS_AUTH_COMMAND"

// authCommandTimeout leaves time for a browser sign-in.
const authCommandTimeout = 2 * time.Minute

// RunAuthCommand runs a sign-in command for a server and gives the headers
// it printed.
func RunAuthCommand(ctx context.Context, command, server string) (http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, authCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	cmd.Env = append(os.Environ(), "ATLANTIS_SERVER="+server)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.Stdin = os.Stdin // a login may ask
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errOut.String())
		if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
			msg = msg[i+1:]
		}
		if msg != "" {
			return nil, fmt.Errorf("the sign-in command failed: %v: %s", err, msg)
		}
		return nil, fmt.Errorf("the sign-in command failed: %v", err)
	}
	return ParseAuthHeaders(out.String())
}

// ParseAuthHeaders reads a sign-in command's output: "Name: value" lines;
// a line that's only a token is "Authorization: Bearer TOKEN".
func ParseAuthHeaders(out string) (http.Header, error) {
	h := http.Header{}
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || strings.ContainsAny(name, " \t") || name == "" {
			if strings.ContainsAny(line, " \t") {
				return nil, fmt.Errorf("the sign-in command printed %q: want Name: value, or a token", short(line))
			}
			h.Set("Authorization", "Bearer "+line)
			continue
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return nil, fmt.Errorf("the sign-in command printed no value for %s", name)
		}
		h.Set(textproto.CanonicalMIMEHeaderKey(name), value)
	}
	if len(h) == 0 {
		return nil, fmt.Errorf("the sign-in command printed nothing")
	}
	return h, nil
}

func short(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

// proxyRefusal says what a refusal that isn't the server's own (no JSON
// reason) looks like: a proxy's sign-in page, most likely ("" if not).
func proxyRefusal(resp *http.Response, target string) string {
	if resp.Request != nil && resp.Request.URL != nil && !sameHost(resp.Request.URL.Host, target) {
		u := resp.Request.URL
		return fmt.Sprintf("sent to %s://%s%s: a sign-in page in front of the server, it seems", u.Scheme, u.Host, u.Path)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		loc, _, _ = strings.Cut(loc, "?")
		return fmt.Sprintf("HTTP %d to %s: a sign-in page in front of the server, it seems", resp.StatusCode, loc)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Sprintf("HTTP %d: a sign-in page in front of the server, it seems", resp.StatusCode)
	}
	return ""
}

func sameHost(host, target string) bool {
	return strings.Contains(target, "://"+host+"/") || strings.HasSuffix(target, "://"+host)
}
