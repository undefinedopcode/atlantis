//go:build !windows

package client

import (
	"context"
	"net"
	"os"
)

// DialLocal connects to a server's local endpoint: its Unix socket.
func DialLocal(ctx context.Context, sock string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", sock)
}

// parseLocal reads a local endpoint written the platform's own way (none
// beyond unix:// and a path here).
func parseLocal(string) (Endpoint, bool, error) { return Endpoint{}, false, nil }

func localString(sock string) string { return "unix://" + sock }

// agentSocket: ssh-agent's socket ($SSH_AUTH_SOCK).
func agentSocket() string { return os.Getenv("SSH_AUTH_SOCK") }
