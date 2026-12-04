package client

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Through a local server's Tailscale node (API revision 32): a server
// address on the tailnet is reached by asking the server on this machine
// to connect (GET /api/tailnet/dial), so the machine needs no Tailscale app
// of its own; when that server can't or won't, by this machine's network,
// as the rex command line does.

// TailnetProtocol is what the dial route upgrades to.
const TailnetProtocol = "rex.tailnet.tcp.v1"

var (
	cgnat    = netip.MustParsePrefix("100.64.0.0/10")
	tailnet6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// IsTailnetHost: a MagicDNS name (….ts.net) or a Tailscale address.
func IsTailnetHost(h string) bool {
	h = strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
	if ip, err := netip.ParseAddr(h); err == nil {
		ip = ip.Unmap()
		return cgnat.Contains(ip) || tailnet6.Contains(ip)
	}
	return strings.HasSuffix(h, ".ts.net") && len(h) > len(".ts.net")
}

// TailnetRefused: the local server turned the connection down.
type TailnetRefused struct {
	Status  int
	Code    string
	Message string
}

func (e *TailnetRefused) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("refused (%d)", e.Status)
}

// DialTailnet asks the server at the local socket sock to connect to
// host:port through its node, and returns the connection.
func DialTailnet(ctx context.Context, sock, host string, port int) (net.Conn, error) {
	c, err := DialLocal(ctx, sock)
	if err != nil {
		return nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	q := url.Values{"host": {strings.Trim(host, "[]")}, "port": {strconv.Itoa(port)}}
	fmt.Fprintf(c, "GET /api/tailnet/dial?%s HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n",
		q.Encode(), TailnetProtocol)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		c.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		var body struct{ Error, Code string }
		json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body)
		c.Close()
		return nil, &TailnetRefused{Status: resp.StatusCode, Code: body.Code, Message: body.Error}
	}
	c.SetDeadline(time.Time{})
	return &bufferedConn{Conn: c, r: br}, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// viaTailnet: o's HTTP client, connecting to tailnet addresses through
// the server at sock first.
func viaTailnet(base *http.Client, sock string) *http.Client {
	var t *http.Transport
	if base != nil {
		if bt, ok := base.Transport.(*http.Transport); ok {
			t = bt.Clone()
		} else if base.Transport != nil {
			return base // a transport of the caller's own: left be
		}
	}
	if t == nil {
		t = http.DefaultTransport.(*http.Transport).Clone()
	}
	direct := t.DialContext
	if direct == nil {
		direct = (&net.Dialer{}).DialContext
	}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, p, err := net.SplitHostPort(addr)
		port, _ := strconv.Atoi(p)
		if err == nil && IsTailnetHost(host) {
			if c, err := DialTailnet(ctx, sock, host, port); err == nil {
				return c, nil
			}
		}
		return direct(ctx, network, addr)
	}
	c := &http.Client{Transport: t}
	if base != nil {
		c.CheckRedirect, c.Jar, c.Timeout = base.CheckRedirect, base.Jar, base.Timeout
	}
	return c
}
