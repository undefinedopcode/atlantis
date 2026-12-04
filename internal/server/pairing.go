package server

import (
	"regexp"
	"strings"
)

// Device pairing (API revision 30): server.pairing.open, confirm, reject,
// close and remove, through which Rex's apps pair a phone with a server
// over Superlogical's relays. atlantis can't pair devices: it answers as
// Rex documents for a server that can't, not_supported, after the checks
// any server makes first. Like Rex, only over the local Unix socket (or
// named pipe); and server.status has no pairing member, which Rex leaves
// out when a server can't pair, so apps offer no Pair button.

var deviceIDPattern = regexp.MustCompile(`^nodekey:[0-9a-fA-F]{64}$`)

func (s *Server) pairingRequest(c *client, method string, a object) (any, error) {
	if !c.principal.Local() {
		return nil, &apiError{"forbidden", "pairing can be managed only over the local Unix socket"}
	}
	switch strings.TrimPrefix(method, "server.pairing.") {
	case "confirm", "reject", "remove":
		id, present := a["device_id"]
		if !present || id == nil || id == "" {
			return nil, bad("device_id is required")
		}
		if s, ok := id.(string); !ok || !deviceIDPattern.MatchString(s) {
			return nil, bad(`device_id is not a device ID. A device ID is "nodekey:" followed by 64 hex digits, as the pairing status shows it`)
		}
	}
	return nil, &apiError{"not_supported", "atlantis can't pair devices"}
}
