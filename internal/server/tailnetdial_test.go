package server

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/undefinedopcode/atlantis/internal/identity"
	"github.com/undefinedopcode/atlantis/internal/tailnet"
)

func TestEndpointCovers(t *testing.T) {
	for _, c := range []struct {
		ep   string
		host string
		port int
		want bool
	}{
		{"studio.tail1234.ts.net", "studio.tail1234.ts.net", 7297, true},
		{"studio.tail1234.ts.net", "studio.tail1234.ts.net", 443, true},
		{"studio.tail1234.ts.net", "studio.tail1234.ts.net", 51433, true},
		{"studio.tail1234.ts.net", "studio.tail1234.ts.net", 80, false},
		{"STUDIO.tail1234.ts.net.", "studio.tail1234.ts.net", 7297, true},
		{"https://studio.tail1234.ts.net", "studio.tail1234.ts.net", 443, true},
		{"https://studio.tail1234.ts.net", "studio.tail1234.ts.net", 80, false},
		{"http://studio.tail1234.ts.net", "studio.tail1234.ts.net", 80, true},
		{"http://studio.tail1234.ts.net", "studio.tail1234.ts.net", 443, false},
		{"studio.tail1234.ts.net:9000", "studio.tail1234.ts.net", 9000, true},
		{"studio.tail1234.ts.net:9000", "studio.tail1234.ts.net", 7297, false},
		{"https://me@studio.tail1234.ts.net:8443/x", "studio.tail1234.ts.net", 8443, true},
		{"100.64.0.9", "100.64.0.9", 443, true},
		{"[fd7a:115c:a1e0::9]:7297", "fd7a:115c:a1e0::9", 7297, true},
		{"studio.example.com:7297", "studio.example.com", 7297, false},
		{"unix:///tmp/x.sock", "x", 7297, false},
	} {
		if got := endpointCovers(c.ep, c.host, c.port); got != c.want {
			t.Errorf("%s covers %s:%d: %v", c.ep, c.host, c.port, got)
		}
	}
}

// dialVia asks srv's tailnet dial route, over a Unix socket (or over TCP at
// url when sock is ""), with the given query; it returns the answer and
// the connection, positioned after it.
func dialVia(t *testing.T, srv *Server, url, query string, upgrade bool, early string) (*http.Response, net.Conn, *bufio.Reader) {
	t.Helper()
	var c net.Conn
	var err error
	if srv != nil {
		sock := filepath.Join(t.TempDir(), "s")
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		hs := &http.Server{Handler: srv.Handler(), ConnContext: identity.ConnContext}
		go hs.Serve(l)
		t.Cleanup(func() { hs.Close() })
		c, err = net.Dial("unix", sock)
	} else {
		c, err = net.Dial("tcp", strings.TrimPrefix(url, "ws://"))
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	req := "GET /api/tailnet/dial?" + query + " HTTP/1.1\r\nHost: localhost\r\n"
	if upgrade {
		req += "Connection: Upgrade\r\nUpgrade: rex.tailnet.tcp.v1\r\n"
	}
	c.Write([]byte(req + "\r\n" + early))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return resp, c, br
}

func refusalOf(resp *http.Response) (int, string, string) {
	var body map[string]string
	json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body["code"], body["error"]
}

// The route refuses as Rex does: in its words, with its codes, and before
// waiting on anything; and dials only the server's hosts.
func TestTailnetDial(t *testing.T) {
	srv, url := startWith(t, Options{StateDir: t.TempDir()})
	if code, c, _ := refusalOf(first(dialVia(t, nil, strings.Split(url, "/api")[0], "host=a.ts.net&port=1", true, ""))); code != 403 || c != "forbidden" {
		t.Errorf("over TCP: %d %s", code, c)
	}
	if code, c, msg := refusalOf(first(dialVia(t, srv, "", "host=a.ts.net&port=1", true, ""))); code != 400 || c != "not_supported" {
		t.Errorf("no node: %d %s %s", code, c, msg)
	}
	ft := &fakeTailnet{}
	srv.SetTailnet(ft)
	r := connect(t, url, nil)
	r.must("hosts.put", map[string]any{"host": map[string]any{"label": "studio",
		"endpoints": []any{"https://studio.tail1234.ts.net", "100.64.0.9:9000"}}})
	for _, c := range []struct {
		query   string
		upgrade bool
		status  int
		code    string
		msg     string
	}{
		{"host=studio.tail1234.ts.net&port=443", false, 400, "", "ask to upgrade to rex.tailnet.tcp.v1"},
		{"host=studio.tail1234.ts.net", true, 400, "", "name the device as host and a port from 1 to 65535 as port"},
		{"host=studio.tail1234.ts.net&port=70000", true, 400, "", "name the device as host and a port from 1 to 65535 as port"},
		{"port=443", true, 400, "", "name the device as host and a port from 1 to 65535 as port"},
		{"host=studio.example.com&port=443", true, 400, "bad_request", "studio.example.com is not a tailnet name or address"},
		{"host=10.0.0.1&port=443", true, 400, "bad_request", "10.0.0.1 is not a tailnet name or address"},
		{"host=studio.tail1234.ts.net&port=80", true, 403, "refused",
			"studio.tail1234.ts.net:80 is not an address of a host in this server's host list; add the host first"},
		{"host=100.64.0.9&port=443", true, 403, "refused",
			"100.64.0.9:443 is not an address of a host in this server's host list; add the host first"},
		{"host=STUDIO.tail1234.ts.net.&port=7297", true, 409, "conflict", tailnet.ErrOff.Error()},
	} {
		status, code, msg := refusalOf(first(dialVia(t, srv, "", c.query, c.upgrade, "")))
		if status != c.status || code != c.code || msg != c.msg {
			t.Errorf("%s: %d %q %q", c.query, status, code, msg)
		}
	}
	ft.dial = func(context.Context, string, string) (net.Conn, error) { return nil, tailnet.ErrNoOutbound }
	if status, code, msg := refusalOf(first(dialVia(t, srv, "", "host=100.64.0.9&port=9000", true, ""))); status != 409 ||
		code != "conflict" || msg != "turn on outbound connections for Tailscale before connecting to a tailnet device" {
		t.Errorf("outbound off: %d %s %s", status, code, msg)
	}
	ft.dial = func(context.Context, string, string) (net.Conn, error) { return nil, io.ErrUnexpectedEOF }
	if status, _, _ := refusalOf(first(dialVia(t, srv, "", "host=100.64.0.9&port=9000", true, ""))); status != 502 {
		t.Errorf("unreachable: %d", status)
	}

	// Connected: 101, then the device's bytes, those sent with the request
	// too; each side's end passed on.
	echo := echoServer(t, "tcp", "127.0.0.1:0")
	var dialed string
	ft.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = network + " " + addr
		return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
	}
	resp, c, br := dialVia(t, srv, "", "host=studio.tail1234.ts.net&port=443", true, "early")
	if resp.StatusCode != 101 || resp.Header.Get("Upgrade") != "rex.tailnet.tcp.v1" || dialed != "tcp studio.tail1234.ts.net:443" {
		t.Fatalf("connected: %d %v, dialed %q", resp.StatusCode, resp.Header, dialed)
	}
	c.(*net.UnixConn).CloseWrite()
	if got, _ := io.ReadAll(br); string(got) != "echo:early|eof" {
		t.Errorf("relayed %q", got)
	}

	// tls=1: the server does TLS with the device, which must prove it's host.
	if status, _, msg := refusalOf(first(dialVia(t, srv, "", "host=studio.tail1234.ts.net&port=443&tls=1", true, ""))); status != 502 ||
		!strings.Contains(msg, "TLS with studio.tail1234.ts.net:443") {
		t.Errorf("TLS: %d %s", status, msg)
	}
}

func first(resp *http.Response, _ net.Conn, _ *bufio.Reader) *http.Response { return resp }
