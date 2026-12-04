package server

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/internal/tailnet"
)

// Tailnet is the server's Tailscale node, if it has one.
type Tailnet interface {
	Status() tailnet.Status
	Enable(tailnet.Config, string) error
	Disable(ctx context.Context, logout bool) error
	Login(context.Context) error
	Rename(context.Context, string) error
	// Dial connects out through the node (tailnet.ErrOff etc. when it can't).
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
}

// SetTailnet gives the server its node (before it serves anyone).
func (s *Server) SetTailnet(t Tailnet) { s.tailnet = t }

func (s *Server) tailscaleStatus() any {
	if s.tailnet == nil {
		return tailnet.Status{State: "disabled"}
	}
	return s.tailnet.Status()
}

// TailnetChanged announces a new status; once Tailscale is off, its callers
// are cut off.
func (s *Server) TailnetChanged(st tailnet.Status) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if st.State == "disabled" {
		for _, c := range s.clients {
			if c.principal.Kind == "tailscale" && c.conn != nil {
				c.conn.CloseNow()
			}
		}
		for tok, d := range s.streams {
			if d.principal.Kind == "tailscale" {
				if d.conn != nil {
					d.conn.CloseNow()
				}
				d.stream.Close()
				delete(s.streams, tok)
			}
		}
	}
	s.emitLocked("tailscale_status_changed", object{"tailscale": st, "state": st.State})
}

// tailscaleRequest runs server.tailscale.* for a local (Unix socket) caller.
// The node's own calls can wait on the network, so the server's lock is let
// go meanwhile.
func (s *Server) tailscaleRequest(c *client, method string, a object) (any, error) {
	if !c.principal.Local() {
		return nil, &apiError{"forbidden", "Tailscale settings can be changed only over the local Unix socket"}
	}
	if s.tailnet == nil {
		return nil, &apiError{"not_supported", "this server has no Tailscale node"}
	}
	var cfg tailnet.Config
	op := strings.TrimPrefix(method, "server.tailscale.")
	switch op {
	case "enable":
		cfg = tailnet.Config{Hostname: str(a, "hostname"), AllowTailnetMembers: boolArg(a, "allow_tailnet_members", false),
			Outbound:   boolArg(a, "outbound", false),
			ControlURL: str(a, "control_url")}
		if tags, ok := a["advertise_tags"].([]any); ok {
			for _, t := range tags {
				tag, ok := t.(string)
				if !ok {
					return nil, bad("advertise_tags must be strings")
				}
				cfg.AdvertiseTags = append(cfg.AdvertiseTags, tag)
			}
		}
		if err := tailnet.Validate(cfg); err != nil {
			return nil, bad(err.Error())
		}
	case "disable", "logout", "login", "rename":
	case "status":
		return object{"tailscale": s.tailnet.Status()}, nil
	default:
		return nil, &apiError{"method_not_found", "unknown Tailscale method " + method}
	}
	s.mu.Unlock()
	defer s.mu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var err error
	switch op {
	case "enable":
		err = s.tailnet.Enable(cfg, str(a, "auth_key"))
	case "disable":
		err = s.tailnet.Disable(ctx, false)
	case "logout":
		err = s.tailnet.Disable(ctx, true)
	case "login":
		err = s.tailnet.Login(ctx)
	case "rename":
		err = s.tailnet.Rename(ctx, str(a, "hostname"))
	}
	if err != nil {
		return nil, bad(err.Error())
	}
	return object{"tailscale": s.tailnet.Status()}, nil
}
