// Command atlantis is a Rex server.
//
//	atlantis [serve] [--listen 127.0.0.1:51433] [--socket PATH] [--allow-anonymous]
//	         [--shell PATH] [--state-dir DIR]
//	         [--tailscale [--tailscale-hostname NAME] [--tailscale-members]]
//
// Tailscale, once enabled (by --tailscale, or server.tailscale.enable over
// the Unix socket), stays enabled across restarts until disabled. The first
// time it needs a login: the URL is logged and is in server.status; or set
// TS_AUTHKEY to enrol without one.
//
//	atlantis dial-stdio [-S unix://SOCKET] [--autostart=false]
//	atlantis [-S unix://SOCKET] __internal dial-stdio     (Rex's spelling)
//
// relays stdin/stdout to the server's socket, for clients that reach the
// host over ssh (see dialstdio.go).
//
//	atlantis ls | new | kill | session … | server … | config … | version | help
//
// is the command line, as rex's (see cli.go).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/undefinedopcode/atlantis/internal/config"
	"github.com/undefinedopcode/atlantis/internal/identity"
	"github.com/undefinedopcode/atlantis/internal/server"
	"github.com/undefinedopcode/atlantis/internal/tailnet"
)

func main() {
	args := os.Args[1:]
	// Rex's form: rex [-S unix://SOCKET] __internal dial-stdio.
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "__internal" && args[i+1] == "dial-stdio" {
			os.Exit(dialStdio(append(append([]string{}, args[:i]...), args[i+2:]...)))
		}
	}
	if len(args) > 0 {
		switch args[0] {
		case "dial-stdio":
			os.Exit(dialStdio(args[1:]))
		case "serve":
			serve(args[1:])
			return
		case "_resume":
			os.Exit(resumeHelper(args[1:]))
		case "__complete":
			os.Exit(completeMain(args[1:], os.Stdout))
		}
	}
	if at := findCommand(args); at >= 0 {
		os.Exit(runCLI(args, at))
	}
	if w := unknownWord(args); w != "" {
		unknownCommand(w)
	}
	serve(args)
}

// unknownCommand: as Rex says it, and nothing is started.
func unknownCommand(word string) {
	fmt.Fprintf(os.Stderr, "Error: unknown command %q for \"atlantis\"\nRun 'atlantis help' for usage.\n", word)
	os.Exit(1)
}

// cliFlag names flag.Flag where serve's flag set hides the package.
type cliFlag = flag.Flag

func serve(args []string) {
	flag := flag.NewFlagSet("atlantis", flag.ExitOnError)
	listen := flag.String("listen", "127.0.0.1:51433", "TCP address for anonymous callers (empty: none)")
	socket := flag.String("socket", defaultSocket(), "Unix socket for local callers (empty: none)")
	allowAnon := flag.Bool("allow-anonymous", false, "accept anonymous TCP callers from beyond loopback")
	shell := flag.String("shell", "", "the shell for new blocks (default $SHELL)")
	restore := flag.Bool("restore", true, "keep sessions across restarts (in the state directory)")
	noFS := flag.Bool("no-fs", false, "leave out the fs block, so that clients cannot copy files to or from this machine with rex cp")
	resume := flag.Bool("program-resume", os.Geteuid() != 0,
		"let programs say how to start them again (OSC 7577), and do so on restore (default off as root)")
	configPath := flag.String("config", config.DefaultPath(), "the Lua configuration (init.lua); SIGHUP reloads it")
	stateDir := flag.String("state-dir", defaultStateDir(), "where the host id, sessions, hosts and Tailscale keys are kept")
	accountsPath := flag.String("accounts", config.DefaultAccountsPath(), "the accounts file: who may connect (if it exists; SIGHUP reloads it)")
	tsOn := flag.Bool("tailscale", false, "join the tailnet as a node of its own (kept enabled)")
	tsHost := flag.String("tailscale-hostname", "", "the node's hostname (default atlantis)")
	tsMembers := flag.Bool("tailscale-members", false, "admit every tailnet member, not just the owner")
	trace := flag.String("trace", "", "write every control message, in and out, to this file (- for stderr)")
	version := flag.Bool("version", false, "print the version")
	flag.Parse(args)
	if flag.NArg() > 0 {
		unknownCommand(flag.Arg(0))
	}
	if *version {
		fmt.Println("atlantis", server.Version)
		return
	}
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	var traceTo io.Writer
	switch *trace {
	case "":
	case "-":
		traceTo = os.Stderr
	default:
		f, err := os.OpenFile(*trace, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			log.Fatalf("trace: %v", err)
		}
		defer f.Close()
		traceTo = f
	}
	// Listening comes first: a server already here (its socket, its port)
	// stops this one before it restores any session or starts any program.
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
	accountsGiven := false // then the file must exist
	flag.Visit(func(f *cliFlag) { accountsGiven = accountsGiven || f.Name == "accounts" })
	srv := server.New(server.Options{Shell: *shell, NoFS: *noFS, Identity: identity.Policy{AllowAnonymous: *allowAnon}, Trace: traceTo,
		ConfigPath: *configPath, StateDir: *stateDir, Persist: *restore,
		ProgramResume: *resume, ResumeHelper: resumeHelperArgv(),
		Stop:         func() { syscall.Kill(os.Getpid(), syscall.SIGTERM) },
		AccountsPath: *accountsPath, AccountsRequired: accountsGiven})
	if err := srv.LoadAccounts(); err != nil {
		log.Fatalf("loading accounts file: %v", err)
	}
	if srv.AccountsActive() {
		log.Printf("accounts file %s decides who may connect", *accountsPath)
	}
	srv.LoadConfig()
	if n, err := srv.RestoreSessions(); err != nil {
		log.Printf("restoring sessions: %v", err)
	} else if n > 0 {
		log.Printf("restored %d session(s)", n)
	}
	if id, err := hostID(*stateDir); err != nil {
		log.Printf("host id: %v (using a fresh one)", err)
	} else {
		srv.SetHostID(id)
	}
	node, err := tailnet.New(*stateDir, srv.Handler(), func(st tailnet.Status) {
		srv.TailnetChanged(st)
		switch {
		case st.AuthURL != "" && st.State == "needs_login":
			log.Printf("tailscale: log in at %s", st.AuthURL)
		case st.State == "running" && st.DNSName != "":
			log.Printf("tailscale: running as %s (https %s)", st.DNSName, st.HTTPS.State)
		}
	}, log.Printf)
	if err != nil {
		log.Fatal(err)
	}
	srv.SetTailnet(node)
	node.SetAdmitAll(srv.AccountsActive)
	defer node.Close()
	if *tsOn {
		if err := node.Enable(tailnet.Config{Hostname: *tsHost, AllowTailnetMembers: *tsMembers}, os.Getenv("TS_AUTHKEY")); err != nil {
			log.Fatalf("tailscale: %v", err)
		}
	} else if err := node.Resume(); err != nil {
		log.Printf("tailscale: %v", err)
	}
	hs := &http.Server{Handler: srv.Handler(), ConnContext: identity.ConnContext, ReadHeaderTimeout: 10 * time.Second}

	for _, l := range listeners {
		log.Printf("atlantis %s listening on %s %s", server.Version, l.Addr().Network(), l.Addr())
		go func(l net.Listener) {
			if err := hs.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatal(err)
			}
		}(l)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for s := range sig {
		if s != syscall.SIGHUP {
			break
		}
		r := srv.ReloadConfig()
		log.Printf("config reloaded (generation %v)", r["generation"])
	}
	log.Print("shutting down")
	srv.Close()
	node.Close()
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
