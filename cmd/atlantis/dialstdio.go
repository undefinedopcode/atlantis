package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/internal/client"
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
	conn, err := client.DialLocal(context.Background(), sock)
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

// startServer runs atlantis in the background on a socket only, for
// dial-stdio and the command line's autostart.
func startServer(sock string) error {
	_, err := startDetached([]string{"--socket", sock, "--listen", ""}, defaultStateDir(), 0)
	return err
}

// startDetached runs "atlantis serve ARGS" in the background, in a session
// of its own so the terminal (or ssh connection) ending doesn't take it
// down, with its log in the state directory: server.log, moved aside to
// server.log.1 first if it is over maxLog bytes (0: no limit).
func startDetached(args []string, stateDir string, maxLog int64) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return 0, err
	}
	logPath := filepath.Join(stateDir, "server.log")
	if fi, err := os.Stat(logPath); err == nil && maxLog > 0 && fi.Size() > maxLog {
		os.Rename(logPath, logPath+".1")
	}
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, err
	}
	defer logf.Close()
	var cmd *exec.Cmd
	for _, attr := range detachedAttrs() {
		cmd = exec.Command(exe, append([]string{"serve"}, args...)...)
		cmd.Stdout, cmd.Stderr = logf, logf
		cmd.SysProcAttr = attr
		if err = cmd.Start(); err == nil {
			break
		}
	}
	if err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	// Reaped if it dies while this process still runs (a bad flag, say).
	go cmd.Wait()
	return pid, nil
}

func waitDial(sock string, d time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(d)
	for {
		c, err := client.DialLocal(context.Background(), sock)
		if err == nil || time.Now().After(deadline) {
			return c, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}
