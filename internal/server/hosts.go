package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Hosts: the remote servers clients offer to connect to. They come from the
// configuration (rex.host) and from hosts.put, kept in <state>/hosts.json.
// A stored record overrides the configured one with its id; removing a
// configured host hides it until the configuration stops declaring it.

type storedHosts struct {
	Version int      `json:"version"`
	Records []object `json:"records"`
	Removed []string `json:"removed,omitempty"`
}

func (s *Server) hostsFile() string {
	if s.opts.StateDir == "" {
		return ""
	}
	return filepath.Join(s.opts.StateDir, "hosts.json")
}

func (s *Server) readHostsLocked() (storedHosts, error) {
	h := storedHosts{Version: 1}
	f := s.hostsFile()
	if f == "" {
		return h, nil
	}
	data, err := os.ReadFile(f)
	if os.IsNotExist(err) {
		return h, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &h)
	}
	if err != nil {
		return h, &apiError{"conflict", fmt.Sprintf("can't read %s: %v", f, err)}
	}
	return h, nil
}

func (s *Server) writeHostsLocked(h storedHosts) error {
	f := s.hostsFile()
	if f == "" {
		return &apiError{"not_supported", "the server has no state directory"}
	}
	data, _ := json.MarshalIndent(h, "", "  ")
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		return err
	}
	tmp := f + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f)
}

// configHostID is a configured host's id, stable across loads.
func configHostID(label string) string {
	sum := sha256.Sum256([]byte("atlantis host:" + label))
	b := sum[:16]
	b[6] = b[6]&0x0f | 0x50
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("host:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (s *Server) hostListLocked() []any {
	stored, _ := s.readHostsLocked()
	byID := map[string]object{}
	for _, r := range stored.Records {
		byID[str(r, "id")] = r
	}
	removed := map[string]bool{}
	for _, id := range stored.Removed {
		removed[id] = true
	}
	out := []any{}
	seen := map[string]bool{}
	for _, h := range s.cfg.Hosts {
		id := configHostID(str(h, "label"))
		if removed[id] {
			continue
		}
		rec := object{"id": id, "label": h["label"], "endpoints": h["endpoints"], "source": "config"}
		if r := byID[id]; r != nil {
			rec = object{"id": id, "label": r["label"], "endpoints": r["endpoints"], "source": "api"}
		}
		seen[id] = true
		out = append(out, rec)
	}
	for _, r := range stored.Records {
		if id := str(r, "id"); !seen[id] && !s.isConfigHostLocked(id) {
			out = append(out, object{"id": id, "label": r["label"], "endpoints": r["endpoints"], "source": "api"})
		}
	}
	return out
}

func (s *Server) isConfigHostLocked(id string) bool {
	for _, h := range s.cfg.Hosts {
		if configHostID(str(h, "label")) == id {
			return true
		}
	}
	return false
}

func (s *Server) hostsHashLocked() string {
	data, _ := json.Marshal(s.hostListLocked())
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// hostsChangedLocked announces a change in the list, if there is one.
func (s *Server) hostsChangedLocked() {
	h := s.hostsHashLocked()
	if h == s.hostsHash {
		return
	}
	s.hostsHash = h
	for _, c := range s.clients {
		if c.conn != nil {
			s.sendLocked(c, "hosts_changed", object{"hash": h})
		}
	}
}

func (s *Server) hostsPutLocked(a object) (any, error) {
	h := asObj(a["host"])
	if h == nil {
		return nil, bad("host is required")
	}
	label := strings.TrimSpace(str(h, "label"))
	if label == "" || len(label) > 256 {
		return nil, bad("a host needs a label of at most 256 bytes")
	}
	eps, _ := h["endpoints"].([]any)
	if len(eps) == 0 || len(eps) > 16 {
		return nil, bad("a host needs 1 to 16 endpoints")
	}
	for _, e := range eps {
		if s, ok := e.(string); !ok || strings.TrimSpace(s) == "" || len(s) > 2048 {
			return nil, bad("endpoints must be addresses")
		}
	}
	stored, err := s.readHostsLocked()
	if err != nil {
		return nil, err
	}
	id := str(h, "id")
	idx := -1
	for i, r := range stored.Records {
		if str(r, "id") == id {
			idx = i
		}
	}
	switch {
	case id == "":
		id = "host:" + uuid()
	case idx < 0 && !s.isConfigHostLocked(id):
		return nil, missing("host not found")
	}
	rec := object{"id": id, "label": label, "endpoints": eps}
	if idx >= 0 {
		stored.Records[idx] = rec
	} else {
		stored.Records = append(stored.Records, rec)
	}
	if err := s.writeHostsLocked(stored); err != nil {
		return nil, err
	}
	s.hostsChangedLocked()
	return object{"host": object{"id": id, "label": label, "endpoints": eps, "source": "api"}}, nil
}

func (s *Server) hostsRemoveLocked(a object) (any, error) {
	id := str(a, "id")
	stored, err := s.readHostsLocked()
	if err != nil {
		return nil, err
	}
	found := false
	kept := stored.Records[:0]
	for _, r := range stored.Records {
		if str(r, "id") == id {
			found = true
			continue
		}
		kept = append(kept, r)
	}
	stored.Records = kept
	if s.isConfigHostLocked(id) {
		found = true
		stored.Removed = append(stored.Removed, id)
	}
	if !found {
		return nil, missing("host not found")
	}
	if err := s.writeHostsLocked(stored); err != nil {
		return nil, err
	}
	s.hostsChangedLocked()
	return object{}, nil
}
