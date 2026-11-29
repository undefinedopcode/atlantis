//go:build !windows

package identity

import (
	"fmt"
	"net"
	"os"
)

// localPeer identifies a caller on the server's Unix socket: ok is false
// for any other connection.
func localPeer(c net.Conn) (p Principal, ok bool, err error) {
	uc, isUnix := c.(*net.UnixConn)
	if !isUnix {
		return Principal{}, false, nil
	}
	uid, err := peerUID(uc)
	if err != nil {
		return Principal{}, true, fmt.Errorf("unix peer credentials: %w", err)
	}
	if uid != os.Getuid() {
		return Principal{}, true, fmt.Errorf("unix peer uid %d is not the server's", uid)
	}
	return Principal{Kind: "unix", UID: uid}, true, nil
}
