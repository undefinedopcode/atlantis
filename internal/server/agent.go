package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

// SSH agents for terminals, as Rex has them (API revision 29). Each
// terminal's SSH_AUTH_SOCK is a link of its own, t-<block>, to its
// session's, s-<session>, which leads to the session's agent tunnel
// (f-<session>, an ssh_agent listen tunnel's socket) while there is one, and
// otherwise to the server's own agent (its SSH_AUTH_SOCK when it started).
// So a tunnel reaches terminals that started before it, and a terminal
// whose window moves to another session follows that session's. Each id
// in a name is its last 12 characters, as Rex's are, to keep socket paths
// short. Not on Windows.

var (
	agentMu sync.Mutex
	// agentLinks: each terminal's link, by block id, removed when it closes.
	agentLinks = map[string]string{}
)

// agentDir: the server's directory of links (0700), under the runtime
// directory, named for its state directory.
func (s *Server) agentDir() (string, error) {
	if runtime.GOOS == "windows" {
		return "", fmt.Errorf("no SSH agent links on Windows")
	}
	s.agentOnce.Do(func() {
		root := os.Getenv("XDG_RUNTIME_DIR")
		if root == "" {
			root = filepath.Join(os.TempDir(), fmt.Sprintf("atlantis-%d", os.Getuid()))
		} else {
			root = filepath.Join(root, "atlantis")
		}
		key := s.opts.StateDir
		if key == "" {
			key = s.instanceID
		}
		sum := sha256.Sum256([]byte(key))
		s.agentPath = filepath.Join(root, "agent", hex.EncodeToString(sum[:4]))
		if err := os.MkdirAll(s.agentPath, 0o700); err != nil {
			s.agentErr = err
			return
		}
		for p := s.agentPath; p != filepath.Dir(root); p = filepath.Dir(p) {
			os.Chmod(p, 0o700)
		}
	})
	return s.agentPath, s.agentErr
}

func tail12(id string) string {
	if len(id) > 12 {
		return id[len(id)-12:]
	}
	return id
}

// agentTunnelPath: where a session's agent tunnel listens.
func (s *Server) agentTunnelPath(sessionID string) (string, error) {
	dir, err := s.agentDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "f-"+tail12(sessionID)), nil
}

// relink points link at target (or removes it, target ""), in one step.
func relink(link, target string) {
	if target == "" {
		os.Remove(link)
		return
	}
	tmp := link + ".new"
	os.Remove(tmp)
	if os.Symlink(target, tmp) == nil {
		os.Rename(tmp, link)
	}
}

// sessionAgentLocked points a session's link at its tunnel, else the
// server's agent; agentMu held.
func (s *Server) sessionAgentLocked(dir, sessionID string) string {
	link := filepath.Join(dir, "s-"+tail12(sessionID))
	target := s.agentTunnels[sessionID]
	if target == "" {
		target = s.ambientAgent
	}
	relink(link, target)
	return link
}

// agentTunnelUp: a session's agent tunnel listens at sock.
func (s *Server) agentTunnelUp(sessionID, sock string) {
	agentMu.Lock()
	defer agentMu.Unlock()
	s.agentTunnels[sessionID] = sock
	if dir, err := s.agentDir(); err == nil {
		s.sessionAgentLocked(dir, sessionID)
	}
}

// agentTunnelDown: the tunnel at sock has closed; its session goes back to
// the server's agent.
func (s *Server) agentTunnelDown(sock string) {
	agentMu.Lock()
	defer agentMu.Unlock()
	for sid, p := range s.agentTunnels {
		if p == sock {
			delete(s.agentTunnels, sid)
			if dir, err := s.agentDir(); err == nil {
				s.sessionAgentLocked(dir, sid)
			}
		}
	}
}

// terminalAgent: a terminal's SSH_AUTH_SOCK, leading to its session's
// agent ("" if there can't be one).
func (s *Server) terminalAgent(sessionID, blockID string) string {
	dir, err := s.agentDir()
	if err != nil {
		return ""
	}
	agentMu.Lock()
	defer agentMu.Unlock()
	sessionLink := s.sessionAgentLocked(dir, sessionID)
	link := filepath.Join(dir, "t-"+tail12(blockID))
	relink(link, sessionLink)
	agentLinks[blockID] = link
	return link
}

// moveTerminalAgent: the terminal is in another session now.
func (s *Server) moveTerminalAgent(sessionID, blockID string) {
	dir, err := s.agentDir()
	if err != nil {
		return
	}
	agentMu.Lock()
	defer agentMu.Unlock()
	link, ok := agentLinks[blockID]
	if !ok {
		return
	}
	relink(link, s.sessionAgentLocked(dir, sessionID))
}

// terminalAgentGone: the terminal has closed.
func terminalAgentGone(blockID string) {
	agentMu.Lock()
	defer agentMu.Unlock()
	if link, ok := agentLinks[blockID]; ok {
		os.Remove(link)
		delete(agentLinks, blockID)
	}
}
