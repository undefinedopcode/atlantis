// Command atlantis is a Rex server.
//
//	atlantis [serve] [--listen 127.0.0.1:51433] [--socket PATH] [--allow-anonymous]
//	         [--extra-listen ENDPOINT]... [--tls-cert FILE --tls-key FILE]
//	         [--accounts FILE] [--shell PATH] [--state-dir DIR]
//	         [--proxy-listen ENDPOINT]... [--auth-proxy FILE] [--oidc FILE]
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
// is the command line, as rex's (see cli.go). Run as atlantis-open (a link
// the packages install), it is atlantis open: new terminals get
// BROWSER=atlantis-open, so links open on the app's computer.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/undefinedopcode/atlantis/internal/identity"
	"github.com/undefinedopcode/atlantis/internal/server"
	"github.com/undefinedopcode/atlantis/internal/tailnet"
	"github.com/undefinedopcode/atlantis/internal/tlsfile"
	"github.com/undefinedopcode/atlantis/pkg/config"
)

func main() {
	args := os.Args[1:]
	// atlantis-open URL|FILE... is atlantis open, for $BROWSER, which takes
	// one program name (rex-open too, where rex is a link to atlantis).
	if name := filepath.Base(os.Args[0]); name == "atlantis-open" || name == "rex-open" {
		os.Exit(runCLI(append([]string{"open"}, args...), 0))
	}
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
		case "_console-mode":
			os.Exit(consoleModeMain(args[1:]))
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

// defaultBrowser is BROWSER for new terminals, as Rex sets rex-open:
// atlantis-open, unless the server's own environment has a BROWSER
// (terminals inherit it), REX_BROWSER=off, the server is macOS's or
// Windows's (Rex doesn't there), or atlantis-open isn't on the server's
// PATH (a build that isn't installed).
func defaultBrowser(goos string, getenv func(string) string, lookPath func(string) (string, error)) string {
	if goos == "darwin" || goos == "windows" || getenv("BROWSER") != "" || strings.EqualFold(getenv("REX_BROWSER"), "off") {
		return ""
	}
	if _, err := lookPath("atlantis-open"); err != nil {
		return ""
	}
	return "atlantis-open"
}

// unknownCommand: as Rex says it, and nothing is started.
func unknownCommand(word string) {
	fmt.Fprintf(os.Stderr, "Error: unknown command %q for \"atlantis\"\nRun 'atlantis help' for usage.\n", word)
	os.Exit(1)
}

// endpoint is a TCP listener's address, from --listen: HOST:PORT (plain
// HTTP), or Rex's spelling, http://HOST[:PORT] or https://HOST[:PORT] (port
// 7297, Rex's, when none is given).
type endpoint struct {
	addr string
	tls  bool
}

func parseEndpoint(spec string) (endpoint, error) {
	scheme, rest, found := strings.Cut(spec, "://")
	if !found {
		if _, _, err := net.SplitHostPort(spec); err != nil {
			return endpoint{}, fmt.Errorf("want HOST:PORT, http://HOST[:PORT] or https://HOST[:PORT]")
		}
		return endpoint{addr: spec}, nil
	}
	if scheme != "http" && scheme != "https" {
		return endpoint{}, fmt.Errorf("%s endpoints aren't TCP (use --socket for a Unix socket)", scheme)
	}
	rest = strings.TrimSuffix(rest, "/")
	if strings.ContainsAny(rest, "/?#@") {
		return endpoint{}, fmt.Errorf("an endpoint is a host and port, without a path or account")
	}
	if _, _, err := net.SplitHostPort(rest); err != nil {
		rest = net.JoinHostPort(strings.Trim(rest, "[]"), "7297")
	}
	return endpoint{addr: rest, tls: scheme == "https"}, nil
}

// listenerInfo is one listener, as server.status lists it.
type listenerInfo struct {
	endpoint, address, transport, admission string
	primary                                 bool
	tls                                     *tlsfile.Pair
}

func describeListeners(ls []listenerInfo) []any {
	out := []any{}
	for _, l := range ls {
		o := map[string]any{"endpoint": l.endpoint, "addresses": []any{l.address}, "transport": l.transport,
			"admission": l.admission}
		if l.primary {
			o["primary"] = true
		}
		if l.tls != nil {
			o["tls"] = l.tls.Status() // atlantis's own: the certificate in use
		}
		out = append(out, o)
	}
	return out
}

// cliFlag names flag.Flag where serve's flag set hides the package.
type cliFlag = flag.Flag

// serveOptions: atlantis serve's flags, as newServeFlags defines them.
type serveOptions struct {
	listen, oidcPath, proxyPath, tlsCert, tlsKey, socket, shell, configPath, stateDir,
	accountsPath, keysPath, caPath, revokedPath, tsHost, trace *string
	allowAnon, restore, noFS, resume, tsOn, tsMembers, tsOut, version *bool
	extraListen, proxyListen                                          []string
}

// newServeFlags: serve's flag set (server install checks flags with it).
func newServeFlags(h flag.ErrorHandling) (*flag.FlagSet, *serveOptions) {
	flag := flag.NewFlagSet("atlantis", h)
	o := &serveOptions{}
	o.listen = flag.String("listen", "127.0.0.1:51433", "TCP endpoint: HOST:PORT or http://HOST[:PORT], or https://HOST[:PORT] with --tls-cert (port 7297 if none; empty: none)")
	flag.Func("extra-listen", "also listen on this TCP endpoint, as --listen (repeatable)", func(v string) error {
		o.extraListen = append(o.extraListen, v)
		return nil
	})
	flag.Func("proxy-listen", "listen on this TCP endpoint for an identity-aware proxy (Cloudflare Access, Pomerium, oauth2-proxy): every caller must carry its signed identity, as --auth-proxy says (repeatable)", func(v string) error {
		o.proxyListen = append(o.proxyListen, v)
		return nil
	})
	o.oidcPath = flag.String("oidc", config.DefaultOIDCConfigPath(), "the identity providers whose ID tokens sign in, over TLS or from this machine (SIGHUP reloads it)")
	o.proxyPath = flag.String("auth-proxy", config.DefaultProxyConfigPath(), "the auth proxy's configuration: whose signed identities --proxy-listen takes (SIGHUP reloads it)")
	o.tlsCert = flag.String("tls-cert", "", "the certificate (PEM, with its chain) for https:// endpoints; reloaded when it changes and on SIGHUP")
	o.tlsKey = flag.String("tls-key", "", "the certificate's private key (PEM)")
	o.socket = flag.String("socket", defaultSocket(), "Unix socket for local callers (empty: none)")
	o.allowAnon = flag.Bool("allow-anonymous", false, "accept anonymous TCP callers from beyond loopback")
	o.shell = flag.String("shell", "", "the shell for new blocks (default $SHELL)")
	o.restore = flag.Bool("restore", true, "keep sessions across restarts (in the state directory)")
	o.noFS = flag.Bool("no-fs", false, "leave out the fs block, so that clients cannot copy files to or from this machine with rex cp")
	o.resume = flag.Bool("program-resume", os.Geteuid() != 0,
		"let programs say how to start them again (OSC 7577), and do so on restore (default off as root)")
	o.configPath = flag.String("config", config.DefaultPath(), "the Lua configuration (init.lua); SIGHUP reloads it")
	o.stateDir = flag.String("state-dir", defaultStateDir(), "where the host id, sessions, hosts and Tailscale keys are kept")
	o.accountsPath = flag.String("accounts", config.DefaultAccountsPath(), "the accounts file: who may connect (if it exists; SIGHUP reloads it)")
	o.keysPath = flag.String("authorized-keys", config.DefaultAuthorizedKeysPath(),
		"SSH public keys that may sign in as you over https or loopback (if it exists; SIGHUP reloads it)")
	o.caPath = flag.String("trusted-user-ca-keys", config.DefaultTrustedCAKeysPath(),
		"SSH CAs whose user certificates may sign in (if it exists; SIGHUP reloads it)")
	o.revokedPath = flag.String("revoked-keys", config.DefaultRevokedKeysPath(),
		"SSH keys and CAs that may not sign in (if it exists; SIGHUP reloads it)")
	o.tsOn = flag.Bool("tailscale", false, "join the tailnet as a node of its own (kept enabled)")
	o.tsHost = flag.String("tailscale-hostname", "", "the node's hostname (default atlantis)")
	o.tsMembers = flag.Bool("tailscale-members", false, "admit every tailnet member, not just the owner")
	o.tsOut = flag.Bool("tailscale-outbound", false,
		"let programs on this machine reach their tailnet hosts through the node (as rex -S host.ts.net does)")
	o.trace = flag.String("trace", "", "write every control message, in and out, to this file (- for stderr)")
	o.version = flag.Bool("version", false, "print the version")
	return flag, o
}

func serve(args []string) {
	flag, o := newServeFlags(flag.ExitOnError)
	flag.Parse(args)
	if flag.NArg() > 0 {
		unknownCommand(flag.Arg(0))
	}
	if *o.version {
		fmt.Println("atlantis", server.Version)
		return
	}
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	// Signals for the server (and its own stop, server.stop, and a
	// service manager's).
	sig := make(chan os.Signal, 1)
	defer asService(*o.stateDir, sig)()
	setConsoleHelper()

	var traceTo io.Writer
	switch *o.trace {
	case "":
	case "-":
		traceTo = os.Stderr
	default:
		f, err := os.OpenFile(*o.trace, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			log.Fatalf("trace: %v", err)
		}
		defer f.Close()
		traceTo = f
	}
	// Listening comes first: a server already here (its socket, its port)
	// stops this one before it restores any session or starts any program.
	var listeners []net.Listener
	var names []string // for the log
	var described []listenerInfo
	var pair *tlsfile.Pair
	var proxied []bool // listeners[i] is the auth proxy's
	for i, spec := range append(append([]string{*o.listen}, o.extraListen...), o.proxyListen...) {
		if spec == "" {
			continue
		}
		forProxy := i > len(o.extraListen)
		ep, err := parseEndpoint(spec)
		if err != nil {
			log.Fatalf("--listen %s: %v", spec, err)
		}
		if ep.tls && pair == nil {
			if *o.tlsCert == "" || *o.tlsKey == "" {
				log.Fatalf("--listen %s: an https endpoint needs --tls-cert and --tls-key", spec)
			}
			if pair, err = tlsfile.Load(*o.tlsCert, *o.tlsKey, log.Printf); err != nil {
				log.Fatal(err)
			}
		}
		l, err := net.Listen("tcp", ep.addr)
		if err != nil {
			log.Fatal(err)
		}
		info := listenerInfo{endpoint: spec, address: l.Addr().String(), transport: "tcp", admission: "anonymous"}
		if forProxy {
			info.admission = "auth_proxy" // atlantis's own
			host, _, _ := net.SplitHostPort(ep.addr)
			if ip := net.ParseIP(host); !ep.tls && host != "localhost" && (ip == nil || !ip.IsLoopback()) {
				log.Printf("--proxy-listen %s: not loopback, and not https: only the proxy should be able to reach it", spec)
			}
		}
		if ep.tls {
			l, info.tls = tls.NewListener(l, pair.Config()), pair
		}
		listeners, described, proxied = append(listeners, l), append(described, info), append(proxied, forProxy)
		names = append(names, map[bool]string{true: "https", false: "http"}[ep.tls]+"://"+l.Addr().String())
	}
	if pair == nil && (*o.tlsCert != "" || *o.tlsKey != "") {
		log.Fatal("--tls-cert and --tls-key are for https:// endpoints, and there are none")
	}
	localEndpoint := "" // REX_SERVER in terminals
	if *o.socket != "" {
		// The Unix socket (on Windows, the named pipe).
		l, endpoint, transport, cleanup, err := listenLocal(*o.socket)
		if err != nil {
			log.Fatal(err)
		}
		localEndpoint = endpoint
		defer cleanup()
		listeners, proxied = append(listeners, l), append(proxied, false)
		names = append(names, endpoint)
		// The socket is the primary endpoint, as Rex lists it: first.
		described = append([]listenerInfo{{endpoint: endpoint, address: *o.socket, transport: transport,
			admission: "peer_credentials", primary: true}}, described...)
	}
	if len(described) > 0 && !described[0].primary {
		described[0].primary = true
	}
	if len(listeners) == 0 {
		log.Fatal("nothing to listen on: give --listen or --socket")
	}
	accountsGiven := false // then the file must exist
	flag.Visit(func(f *cliFlag) { accountsGiven = accountsGiven || f.Name == "accounts" })
	srv := server.New(server.Options{Shell: *o.shell, NoFS: *o.noFS, Identity: identity.Policy{AllowAnonymous: *o.allowAnon}, Trace: traceTo,
		ConfigPath: *o.configPath, StateDir: *o.stateDir, Persist: *o.restore,
		ProgramResume: *o.resume, ResumeHelper: resumeHelperArgv(), Browser: defaultBrowser(runtime.GOOS, os.Getenv, exec.LookPath),
		Endpoint: localEndpoint,
		Stop: func() {
			select {
			case sig <- syscall.SIGTERM:
			default:
			}
		},
		AccountsPath: *o.accountsPath, AccountsRequired: accountsGiven, AuthorizedKeysPath: *o.keysPath,
		TrustedCAKeysPath: *o.caPath, RevokedKeysPath: *o.revokedPath, ProxyConfigPath: *o.proxyPath, OIDCConfigPath: *o.oidcPath})
	if err := srv.LoadAccounts(); err != nil {
		log.Fatalf("loading accounts file: %v", err)
	}
	if srv.AccountsActive() {
		log.Printf("accounts file %s decides who may connect", *o.accountsPath)
	}
	if err := srv.LoadAuthorizedKeys(); err != nil {
		log.Fatalf("loading SSH keys: %v", err)
	}
	if keys, cas := srv.AuthorizedKeyCount(); keys > 0 || cas > 0 {
		log.Printf("SSH sign-in: %d key(s) of yours, %d trusted CA(s)", keys, cas)
	}
	if err := srv.LoadOIDCConfig(); err != nil {
		log.Fatalf("loading the OIDC configuration: %v", err)
	}
	if issuers := srv.OIDCIssuers(); len(issuers) > 0 {
		log.Printf("OIDC sign-in: ID tokens from %s", strings.Join(issuers, ", "))
		if !srv.AccountsActive() {
			log.Printf("OIDC sign-in: no accounts file yet, so nobody may sign in with it (list them as oidc:EMAIL)")
		}
	}
	if err := srv.LoadProxyConfig(); err != nil {
		log.Fatalf("loading the auth proxy's configuration: %v", err)
	}
	if issuer := srv.ProxyConfigured(); issuer != "" {
		log.Printf("auth proxy: taking identities issued by %s on --proxy-listen", issuer)
	} else if len(o.proxyListen) > 0 {
		log.Fatalf("--proxy-listen needs the auth proxy's configuration (%s)", *o.proxyPath)
	}
	if len(o.proxyListen) > 0 && !srv.AccountsActive() {
		log.Printf("auth proxy: no accounts file yet, so nobody may come in through it (list them as oidc:EMAIL)")
	}
	srv.LoadConfig()
	if n, err := srv.RestoreSessions(); err != nil {
		log.Printf("restoring sessions: %v", err)
	} else if n > 0 {
		log.Printf("restored %d session(s)", n)
	}
	if id, err := hostID(*o.stateDir); err != nil {
		log.Printf("host id: %v (using a fresh one)", err)
	} else {
		srv.SetHostID(id)
	}
	node, err := tailnet.New(*o.stateDir, srv.Handler(), func(st tailnet.Status) {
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
	srv.SetListeners(func() []any { return describeListeners(described) })
	srv.SetTailnet(node)
	node.SetAdmitAll(srv.AccountsActive)
	defer node.Close()
	if *o.tsOn {
		if err := node.Enable(tailnet.Config{Hostname: *o.tsHost, AllowTailnetMembers: *o.tsMembers, Outbound: *o.tsOut}, os.Getenv("TS_AUTHKEY")); err != nil {
			log.Fatalf("tailscale: %v", err)
		}
	} else if err := node.Resume(); err != nil {
		log.Printf("tailscale: %v", err)
	}
	hs := &http.Server{Handler: srv.Handler(), ConnContext: identity.ConnContext, ReadHeaderTimeout: 10 * time.Second}
	hp := &http.Server{Handler: srv.ProxyHandler(), ConnContext: identity.ConnContext, ReadHeaderTimeout: 10 * time.Second}

	if pair != nil {
		go func() { // the expiry warning, now and then
			for range time.Tick(12 * time.Hour) {
				pair.Check()
			}
		}()
	}
	for i, l := range listeners {
		log.Printf("atlantis %s listening on %s", server.Version, names[i])
		go func(l net.Listener, hs *http.Server) {
			if err := hs.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatal(err)
			}
		}(l, map[bool]*http.Server{false: hs, true: hp}[proxied[i]])
	}

	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for s := range sig {
		if s != syscall.SIGHUP {
			break
		}
		r := srv.ReloadConfig()
		log.Printf("config reloaded (generation %v)", r["generation"])
		if pair != nil {
			if err := pair.Reload(); err != nil {
				log.Printf("%v (keeping the certificate in use)", err)
			}
		}
	}
	log.Print("shutting down")
	srv.Close()
	node.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hs.Shutdown(ctx)
	hp.Shutdown(ctx)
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
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	id := fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
	return id, os.WriteFile(path, []byte(id+"\n"), 0o600)
}
