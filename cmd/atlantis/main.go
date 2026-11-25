// Command atlantis is a Rex server.
//
//	atlantis [--listen 127.0.0.1:51433] [--socket PATH] [--allow-anonymous]
//	         [--shell PATH] [--state-dir DIR]
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/undefinedopcode/atlantis/internal/identity"
	"github.com/undefinedopcode/atlantis/internal/server"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:51433", "TCP address for anonymous callers (empty: none)")
	socket := flag.String("socket", defaultSocket(), "Unix socket for local callers (empty: none)")
	allowAnon := flag.Bool("allow-anonymous", false, "accept anonymous TCP callers from beyond loopback")
	shell := flag.String("shell", "", "the shell for new blocks (default $SHELL)")
	stateDir := flag.String("state-dir", defaultStateDir(), "where the host id is kept")
	version := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *version {
		fmt.Println("atlantis", server.Version)
		return
	}
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	srv := server.New(server.Options{Shell: *shell, Identity: identity.Policy{AllowAnonymous: *allowAnon}})
	if id, err := hostID(*stateDir); err != nil {
		log.Printf("host id: %v (using a fresh one)", err)
	} else {
		srv.SetHostID(id)
	}
	hs := &http.Server{Handler: srv.Handler(), ConnContext: identity.ConnContext, ReadHeaderTimeout: 10 * time.Second}

	var listeners []net.Listener
	if *listen != "" {
		l, err := net.Listen("tcp", *listen)
		if err != nil {
			log.Fatal(err)
		}
		listeners = append(listeners, l)
	}
	if *socket != "" {
		if err := os.MkdirAll(filepath.Dir(*socket), 0o700); err != nil {
			log.Fatal(err)
		}
		// A stale socket from a server that's gone: only if nobody answers.
		if c, err := net.Dial("unix", *socket); err == nil {
			c.Close()
			log.Fatalf("%s: another server is listening", *socket)
		}
		os.Remove(*socket)
		l, err := net.Listen("unix", *socket)
		if err != nil {
			log.Fatal(err)
		}
		os.Chmod(*socket, 0o600)
		defer os.Remove(*socket)
		listeners = append(listeners, l)
	}
	if len(listeners) == 0 {
		log.Fatal("nothing to listen on: give --listen or --socket")
	}
	for _, l := range listeners {
		log.Printf("atlantis %s listening on %s %s", server.Version, l.Addr().Network(), l.Addr())
		go func(l net.Listener) {
			if err := hs.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatal(err)
			}
		}(l)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Print("shutting down")
	srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hs.Shutdown(ctx)
}

func defaultSocket() string {
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		return filepath.Join(dir, "atlantis", "control.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("atlantis-%d", os.Getuid()), "control.sock")
}

func defaultStateDir() string {
	if dir := os.Getenv("XDG_STATE_HOME"); dir != "" {
		return filepath.Join(dir, "atlantis")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".local", "state", "atlantis")
	}
	return ""
}

// hostID is kept so clients see the same host across restarts.
func hostID(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("no state directory")
	}
	path := filepath.Join(dir, "host-id")
	if b, err := os.ReadFile(path); err == nil {
		if id := strings.TrimSpace(string(b)); id != "" {
			return id, nil
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	var b [16]byte
	f, err := os.Open("/dev/urandom")
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := f.Read(b[:]); err != nil {
		return "", err
	}
	id := fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
	return id, os.WriteFile(path, []byte(id+"\n"), 0o600)
}
