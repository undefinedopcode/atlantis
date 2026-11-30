//go:build windows

package client

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"

	winio "github.com/tailscale/go-winio"
)

// DialLocal connects to a server's local endpoint: on Windows a named
// pipe, \\.\pipe\NAME (a Unix socket path, for one that is).
func DialLocal(ctx context.Context, sock string) (net.Conn, error) {
	if !strings.HasPrefix(sock, `\\.\pipe\`) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}
	return winio.DialPipeContext(ctx, sock)
}

// parseLocal reads a named pipe, as Windows writes it (\\.\pipe\NAME) or
// as Rex does (npipe:////./pipe/NAME).
func parseLocal(s string) (Endpoint, bool, error) {
	for _, prefix := range []string{`\\.\pipe\`, "//./pipe/", "npipe:////./pipe/", "npipe://./pipe/"} {
		if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
			name := s[len(prefix):]
			if name == "" || strings.ContainsAny(name, `/\`) {
				return Endpoint{}, true, fmt.Errorf("%s: not a pipe name", s)
			}
			return Endpoint{Socket: `\\.\pipe\` + name}, true, nil
		}
	}
	return Endpoint{}, false, nil
}

// agentSocket: ssh-agent's, $SSH_AUTH_SOCK (a pipe or a Unix socket),
// else Windows OpenSSH's agent service's pipe.
func agentSocket() string {
	if s := os.Getenv("SSH_AUTH_SOCK"); s != "" {
		// //./pipe/NAME, as Git for Windows and others write it.
		if e, ok, err := parseLocal(s); ok && err == nil {
			return e.Socket
		}
		return s
	}
	return `\\.\pipe\openssh-ssh-agent`
}

func localString(sock string) string {
	if name, ok := strings.CutPrefix(sock, `\\.\pipe\`); ok {
		return "npipe:////./pipe/" + name
	}
	return "unix://" + sock
}
