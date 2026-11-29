//go:build windows

package identity

import (
	"fmt"
	"net"
	"sync"

	"golang.org/x/sys/windows"
)

// localPeer identifies a caller on the server's named pipe: ok is false for
// any other connection. The pipe lets only the server's account (and
// SYSTEM) open it; the caller's process token says which it is.
func localPeer(c net.Conn) (p Principal, ok bool, err error) {
	if c == nil || c.LocalAddr() == nil || c.LocalAddr().Network() != "pipe" {
		return Principal{}, false, nil
	}
	fd, isFile := c.(interface{ Fd() uintptr })
	if !isFile {
		return Principal{}, true, fmt.Errorf("named pipe: no handle to identify the caller by")
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(fd.Fd()), &pid); err != nil {
		return Principal{}, true, fmt.Errorf("named pipe client: %w", err)
	}
	sid, err := processSID(pid)
	if err != nil {
		return Principal{}, true, fmt.Errorf("named pipe client (pid %d): %w", pid, err)
	}
	own, err := OwnSID()
	if err != nil {
		return Principal{}, true, err
	}
	if sid != own {
		return Principal{}, true, fmt.Errorf("named pipe client %s is not the server's account", sid)
	}
	// Kind "unix": the server's own account, locally (Local), as on a Unix
	// socket; User is the account's SID.
	return Principal{Kind: "unix", User: sid}, true, nil
}

func processSID(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	var token windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token); err != nil {
		return "", err
	}
	defer token.Close()
	u, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

var ownSID struct {
	once sync.Once
	sid  string
	err  error
}

// OwnSID is the server's account's SID (S-1-5-21-…).
func OwnSID() (string, error) {
	ownSID.once.Do(func() {
		u, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			ownSID.err = err
			return
		}
		ownSID.sid = u.User.Sid.String()
	})
	return ownSID.sid, ownSID.err
}
