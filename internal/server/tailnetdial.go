package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/internal/tailnet"
)

// GET /api/tailnet/dial (API revision 32), as Rex has it: a program on the
// server's machine connects to one of its hosts on the tailnet through the
// server's node, so the machine needs no Tailscale app of its own. The
// caller asks to upgrade to rex.tailnet.tcp.v1, naming host and port (and
// tls=1 to have the server do TLS with the device); the server answers 101
// once connected, and every byte after belongs to the device's connection.
// Only over the Unix socket, only to an address of a host in the server's
// host list, and only while the node runs with outbound on.

const tailnetDialProtocol = "rex.tailnet.tcp.v1"

var tailnetDialWait = 10 * time.Second

var (
	cgnat     = netip.MustParsePrefix("100.64.0.0/10")
	tailnet6  = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	errNoHost = "name the device as host and a port from 1 to 65535 as port"
)

func dialRefusal(w http.ResponseWriter, status int, code, msg string) {
	// In Rex's order: error, then code.
	body := struct {
		Error string `json:"error"`
		Code  string `json:"code,omitempty"`
	}{msg, code}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

func asksUpgrade(r *http.Request, protocol string) bool {
	for _, v := range r.Header.Values("Upgrade") {
		for _, p := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(p), protocol) {
				return true
			}
		}
	}
	return false
}

// tailnetHost: a MagicDNS name (….ts.net) or a tailnet address, folded.
func tailnetHost(h string) (string, bool) {
	h = strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
	if ip, err := netip.ParseAddr(h); err == nil {
		ip = ip.Unmap()
		return ip.String(), cgnat.Contains(ip) || tailnet6.Contains(ip)
	}
	return h, strings.HasSuffix(h, ".ts.net") && len(h) > len(".ts.net")
}

// endpointCovers: whether a host record's endpoint reaches host:port. An
// endpoint without a port covers the ports a client tries for it: Rex's
// (7297, and 443 over HTTPS or 80 over HTTP), and atlantis's own 51433.
func endpointCovers(ep, host string, port int) bool {
	ep = strings.TrimSpace(ep)
	if strings.HasPrefix(ep, "unix:") || strings.HasPrefix(ep, "/") || strings.HasPrefix(ep, `\\`) {
		return false
	}
	if !strings.Contains(ep, "://") {
		ep = "rex://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil {
		return false
	}
	h, ok := tailnetHost(u.Hostname())
	if !ok || h != host {
		return false
	}
	if p := u.Port(); p != "" {
		n, _ := strconv.Atoi(p)
		return n == port
	}
	ports := map[string][]int{"rex": {7297, 443, 51433}, "https": {7297, 443}, "wss": {7297, 443},
		"http": {7297, 80, 51433}, "ws": {7297, 80, 51433}}[u.Scheme]
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}

func (s *Server) inHostList(host string, port int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.hostListLocked() {
		eps, _ := asObj(h)["endpoints"].([]any)
		for _, e := range eps {
			if ep, ok := e.(string); ok && endpointCovers(ep, host, port) {
				return true
			}
		}
	}
	return false
}

func (s *Server) tailnetDial(w http.ResponseWriter, r *http.Request) {
	p, ok := s.refuse(w, r)
	if !ok {
		return
	}
	if !p.Local() {
		dialRefusal(w, http.StatusForbidden, "forbidden", "tailnet connections can be asked for only over the local Unix socket")
		return
	}
	if !asksUpgrade(r, tailnetDialProtocol) {
		dialRefusal(w, http.StatusBadRequest, "", "ask to upgrade to "+tailnetDialProtocol)
		return
	}
	q := r.URL.Query()
	given := q.Get("host")
	port, err := strconv.Atoi(q.Get("port"))
	if given == "" || err != nil || port < 1 || port > 65535 {
		dialRefusal(w, http.StatusBadRequest, "", errNoHost)
		return
	}
	if s.tailnet == nil {
		dialRefusal(w, http.StatusBadRequest, "not_supported", "this server can't run Tailscale")
		return
	}
	host, ok := tailnetHost(given)
	if !ok {
		dialRefusal(w, http.StatusBadRequest, "bad_request", given+" is not a tailnet name or address")
		return
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	if !s.inHostList(host, port) {
		dialRefusal(w, http.StatusForbidden, "refused", net.JoinHostPort(strings.Trim(given, "[]"), strconv.Itoa(port))+
			" is not an address of a host in this server's host list; add the host first")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), tailnetDialWait)
	defer cancel()
	conn, err := s.tailnet.Dial(ctx, "tcp", addr)
	if errors.Is(err, tailnet.ErrOff) || errors.Is(err, tailnet.ErrNotRunning) || errors.Is(err, tailnet.ErrNoOutbound) {
		dialRefusal(w, http.StatusConflict, "conflict", err.Error())
		return
	}
	if err != nil {
		dialRefusal(w, http.StatusBadGateway, "", fmt.Sprintf("connecting to %s: %v", addr, err))
		return
	}
	if q.Get("tls") == "1" {
		tc := tls.Client(conn, &tls.Config{ServerName: host})
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			dialRefusal(w, http.StatusBadGateway, "", fmt.Sprintf("TLS with %s: %v", addr, err))
			return
		}
		conn = tc
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		conn.Close()
		dialRefusal(w, http.StatusInternalServerError, "", "the connection can't be taken over")
		return
	}
	caller, rw, err := hj.Hijack()
	if err != nil {
		conn.Close()
		return
	}
	rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + tailnetDialProtocol + "\r\n\r\n")
	if rw.Flush() != nil {
		caller.Close()
		conn.Close()
		return
	}
	go splice(caller, rw.Reader, conn)
}

// splice relays a and b (a's bytes read through ra, which may hold some
// already), passing each side's end on as a half-close.
func splice(a net.Conn, ra *bufio.Reader, b net.Conn) {
	done := make(chan struct{}, 2)
	half := func(dst net.Conn, src io.Reader) {
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	go half(b, ra)
	go half(a, b)
	<-done
	<-done
	a.Close()
	b.Close()
}
