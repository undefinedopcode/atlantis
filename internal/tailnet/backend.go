package tailnet

import (
	"context"
	"net"
	"path/filepath"
	"strings"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

// backend is a tsnet node, behind an interface for tests.
type backend interface {
	Start() error
	Close() error
	Listen(network, addr string) (net.Listener, error)
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
	ListenTLS(network, addr string) (net.Listener, error)
	Status(context.Context) (*ipnstate.Status, error)
	WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)
	Login(context.Context) error
	Logout(context.Context) error
	Rename(ctx context.Context, hostname string) error
	Watch(context.Context) (watcher, error)
	// Cert gets (or renews) the node's HTTPS certificate.
	Cert(ctx context.Context, domain string) error
}

type watcher interface {
	Next() (ipn.Notify, error)
	Close() error
}

type tsnetBackend struct {
	*tsnet.Server
	lc *local.Client
}

func newTSNet(dir string, c Config, authKey string, logf func(string, ...any)) backend {
	// tsnet repeats its login prompt every few seconds; the node logs the
	// URL once itself.
	quiet := func(format string, a ...any) {
		if strings.HasPrefix(format, "To start this tsnet server") {
			return
		}
		logf(format, a...)
	}
	return &tsnetBackend{Server: &tsnet.Server{Dir: filepath.Join(dir, "tailscale"), Hostname: c.Hostname,
		AuthKey: authKey, AdvertiseTags: c.AdvertiseTags, ControlURL: c.ControlURL,
		Logf: func(string, ...any) {}, UserLogf: quiet}}
}

func (b *tsnetBackend) Cert(ctx context.Context, domain string) error {
	_, _, err := b.lc.CertPair(ctx, domain)
	return err
}

func (b *tsnetBackend) Start() error {
	if err := b.Server.Start(); err != nil {
		return err
	}
	lc, err := b.Server.LocalClient()
	b.lc = lc
	return err
}

func (b *tsnetBackend) Status(ctx context.Context) (*ipnstate.Status, error) {
	return b.lc.StatusWithoutPeers(ctx)
}

func (b *tsnetBackend) WhoIs(ctx context.Context, addr string) (*apitype.WhoIsResponse, error) {
	return b.lc.WhoIs(ctx, addr)
}

func (b *tsnetBackend) Login(ctx context.Context) error { return b.lc.StartLoginInteractive(ctx) }

func (b *tsnetBackend) Logout(ctx context.Context) error { return b.lc.Logout(ctx) }

func (b *tsnetBackend) Rename(ctx context.Context, hostname string) error {
	_, err := b.lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{Hostname: hostname}, HostnameSet: true})
	return err
}

func (b *tsnetBackend) Watch(ctx context.Context) (watcher, error) {
	return b.lc.WatchIPNBus(ctx, ipn.NotifyInitialState|ipn.NotifyNoPrivateKeys)
}
