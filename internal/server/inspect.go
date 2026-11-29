package server

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/undefinedopcode/atlantis/internal/term"
)

// client.inspect: one client, as client.list has it plus who it is and
// when it came, and its declared actions apart. Lost clients too (they may
// come back), with when they were lost.
func (s *Server) inspectClientLocked(a object) (any, error) {
	id := str(a, "client_id")
	if !strings.HasPrefix(id, "client:") {
		return nil, bad("client_id must be a client id")
	}
	for _, c := range s.clients {
		if c.id != id {
			continue
		}
		entry := s.clientEntryLocked(c)
		delete(entry, "actions")
		out := object{"client": entry}
		if c.actionList != nil {
			out["actions"] = c.actionList
		}
		return out, nil
	}
	return nil, &apiError{"not_found", "no client " + id}
}

// principalView: who a client is, with its transport and a name to show.
func principalView(c *client) object {
	p := c.principal
	o := object{"kind": p.Kind}
	switch p.Kind {
	case "unix":
		// Rex calls a Unix socket's credentials a peer.
		o["kind"], o["transport"], o["uid"] = "peer", "unix", p.UID
		o["display"] = "uid " + strconv.Itoa(p.UID)
		if u, err := user.LookupId(strconv.Itoa(p.UID)); err == nil {
			o["display"] = u.Username
		}
	case "tailscale":
		o["transport"], o["display"] = "tailscale", p.Login
		if p.Login == "" {
			o["display"] = p.Node
		}
		for k, v := range map[string]string{"user_id": p.User, "login_name": p.Login, "node": p.Node} {
			if v != "" {
				o[k] = v
			}
		}
		if len(p.Tags) > 0 {
			o["tags"] = p.Tags
		}
	case "ssh":
		// atlantis's own: signed in with an SSH key.
		o["transport"], o["display"], o["fingerprint"] = "tcp", p.Fingerprint, p.Fingerprint
		if p.Login != "" {
			o["display"], o["comment"] = p.Login, p.Login
		}
	case "ssh-cert":
		// atlantis's own: signed in with an SSH certificate.
		o["transport"], o["display"], o["fingerprint"] = "tcp", p.Login, p.Fingerprint
		o["key_id"], o["cert_principals"], o["serial"], o["ca"] = p.Login, p.CertPrincipals, p.Serial, p.CA
	case "oidc":
		// atlantis's own: let in by an auth proxy.
		o["transport"], o["display"], o["issuer"] = "tcp", p.Login, p.Issuer
		if p.Login == "" {
			o["display"] = p.User
		}
		for k, v := range map[string]string{"subject": p.User, "email": p.Login} {
			if v != "" {
				o[k] = v
			}
		}
		if len(p.Groups) > 0 {
			o["groups"] = p.Groups
		}
	default:
		o["transport"], o["display"] = "tcp", "anonymous"
	}
	return o
}

// list_dir: a directory's entries, for completing paths and picking files.
// A relative path is the terminal's directory's; "~" is home. Directories
// only unless files; names starting with prefix (any case); in the
// directory's own order; at most limit (2000) entries and about 48 KiB of
// them, else truncated. A missing, non-directory or unreadable path is a
// status, not an error.
func listDir(t *term.Terminal, a object) (any, error) {
	home, _ := os.UserHomeDir()
	path := str(a, "path")
	switch {
	case path == "~" || strings.HasPrefix(path, "~/"):
		path = filepath.Clean(home + path[1:])
	case filepath.IsAbs(path):
		path = filepath.Clean(path)
	default:
		path = filepath.Join(blockDir(t), path)
	}
	entries := []any{}
	out := object{"path": path, "home": home, "status": "ok", "entries": entries, "truncated": false}
	dir, err := os.Open(path)
	if err == nil {
		defer dir.Close()
		var fi os.FileInfo
		if fi, err = dir.Stat(); err == nil && !fi.IsDir() {
			err = syscall.ENOTDIR
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			out["status"] = "missing"
		case errors.Is(err, syscall.ENOTDIR):
			out["status"] = "not_dir"
		case errors.Is(err, os.ErrPermission):
			out["status"] = "denied"
		default:
			return nil, err
		}
		return out, nil
	}
	limit := intArg(a, "limit")
	if limit <= 0 {
		limit = 2000
	}
	prefix := strings.ToLower(str(a, "prefix"))
	files, _ := a["files"].(bool)
	budget := 48 << 10
	for {
		batch, err := dir.ReadDir(256)
		for _, e := range batch {
			name := e.Name()
			if !strings.HasPrefix(strings.ToLower(name), prefix) {
				continue
			}
			link := e.Type()&os.ModeSymlink != 0
			isDir := e.IsDir()
			if link {
				target, err := os.Stat(filepath.Join(path, name))
				if err != nil {
					continue // a broken link
				}
				isDir = target.IsDir()
			}
			if !isDir && !files {
				continue
			}
			if len(entries) >= limit || budget < len(name)+40 {
				out["entries"], out["truncated"] = entries, true
				return out, nil
			}
			budget -= len(name) + 40
			item := object{"name": name}
			if link {
				item["symlink"] = true
			}
			if !isDir {
				item["file"] = true
			}
			entries = append(entries, item)
		}
		if err != nil || len(batch) == 0 {
			break
		}
	}
	out["entries"] = entries
	return out, nil
}
