package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// dialStdio relays stdin/stdout to the server's Unix socket: the far end of
// a Rex client's ssh:// connection. The client runs, on the host,
//
//	rex [-S unix://SOCKET] __internal dial-stdio
//
// (so a ~/.local/bin/rex link to atlantis serves Rex clients too), or
// atlantis dial-stdio [-S unix://SOCKET]. With no server listening, one is
// started, detached, unless --autostart=false.
func dialStdio(args []string) int {
	fs := flag.NewFlagSet("dial-stdio", flag.ContinueOnError)
	endpoint := fs.String("S", "", "the server's socket: unix:///path or /path (default atlantis's)")
	autostart := fs.Bool("autostart", true, "start a server if none is listening")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sock, err := socketPath(*endpoint)
	if err != nil {
		fmt.Fprintln(os.Stderr, "atlantis:", err)
		return 2
	}
	conn, err := net.Dial("unix", sock)
	if err != nil && *autostart && *endpoint == "" {
		if err = startServer(sock); err == nil {
			conn, err = waitDial(sock, 10*time.Second)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "atlantis: no server at %s: %v\n", sock, err)
		return 1
	}
	return relay(conn.(*net.UnixConn), os.Stdin, os.Stdout)
}

// relay copies both ways until the server closes. The client's EOF is passed
// on as a half-close, so the server sees it and closes in turn.
func relay(conn *net.UnixConn, in io.Reader, out io.Writer) int {
	done := make(chan struct{})
	go func() {
		io.Copy(conn, in)
		conn.CloseWrite()
	}()
	go func() {
		io.Copy(out, conn)
		close(done)
	}()
	<-done
	conn.Close()
	return 0
}

// socketPath reads -S: unix:///path, unix://path or a path. Empty is
// atlantis's default socket.
func socketPath(endpoint string) (string, error) {
	switch {
	case endpoint == "":
		return defaultSocket(), nil
	case strings.HasPrefix(endpoint, "unix://"):
		endpoint = strings.TrimPrefix(endpoint, "unix://")
	case strings.Contains(endpoint, "://"):
		return "", fmt.Errorf("dial-stdio relays to a Unix socket, not %s", endpoint)
	}
	if !filepath.IsAbs(endpoint) {
		return "", errors.New("the socket path must be absolute")
	}
	return endpoint, nil
}

// startServer runs atlantis in the background, in a session of its own so
// the ssh connection's end doesn't take it down, with its log in the state
// directory.
func startServer(sock string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	state := defaultStateDir()
	if err := os.MkdirAll(state, 0o700); err != nil {
		return err
	}
	logf, err := os.OpenFile(filepath.Join(state, "server.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	cmd := exec.Command(exe, "serve", "--socket", sock, "--listen", "")
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func waitDial(sock string, d time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(d)
	for {
		c, err := net.Dial("unix", sock)
		if err == nil || time.Now().After(deadline) {
			return c, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}
