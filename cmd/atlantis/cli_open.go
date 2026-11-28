package main

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"

	"github.com/undefinedopcode/atlantis/internal/client"
)

// atlantis open URL|FILE...: as rex open, each one opened on the app's
// computer (client.url.open), so it can be $BROWSER. A path that names a
// file here goes as a file:// URL, for the app to copy and open; anything
// else needs a scheme (https:, mailto:). The app: -C's (or $REX_CLIENT's),
// else the one that owns the block it runs in (-b, $REX_BLOCK), else the
// owner of the focused block of the session's window, else the only app.

var hasScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

func cmdOpen(c *cli, args []string) error {
	fs := c.flags("URL|FILE... [-s SESSION] [-b BLOCK]")
	tf := addTargetFlags(fs, false, true)
	words, rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	words = append(words, rest...)
	if len(words) == 0 {
		return usageError{"open URL|FILE..."}
	}
	var urls []string
	for _, w := range words {
		u, err := openURL(w)
		if err != nil {
			return err
		}
		urls = append(urls, u)
	}
	if c.clientRef == "" {
		c.clientRef = os.Getenv("REX_CLIENT")
	}
	conn, err := c.connect(false)
	if err != nil {
		return err
	}
	defer conn.Close()
	cl, why, sessionID, blockID, err := c.openClient(conn, tf)
	if err != nil {
		return err
	}
	if c.verbose {
		fmt.Fprintf(c.err, "atlantis open: using %s (%s), %s\n", shortID(str(cl, "client_id")), clientName(cl), why)
	}
	for _, u := range urls {
		p := object{"client_id": str(cl, "client_id"), "action": "client.url.open", "args": object{"url": u}, "origin": "cli"}
		addWhere(p, sessionID, blockID)
		if _, err := c.call(conn, "client.perform", p); err != nil {
			return err
		}
	}
	return nil
}

// openURL: a file here as a file:// URL, else a URL as given.
func openURL(arg string) (string, error) {
	if fi, err := os.Stat(arg); err == nil {
		if fi.IsDir() {
			return "", fmt.Errorf("%s is a directory, and only files can be opened", arg)
		}
		abs, err := filepath.Abs(arg)
		if err != nil {
			return "", err
		}
		return (&url.URL{Scheme: "file", Path: abs}).String(), nil
	}
	if !hasScheme.MatchString(arg) {
		return "", fmt.Errorf("%s is not a file here, nor a URL (one starts with a scheme, such as https:)", arg)
	}
	return arg, nil
}

// openClient: the app to open on, why it's that one, and where it runs.
func (c *cli) openClient(conn *client.Conn, tf targetFlags) (cl object, why, sessionID, blockID string, err error) {
	clients, err := listClients(c, conn)
	if err != nil {
		return nil, "", "", "", err
	}
	if c.clientRef != "" {
		cl, err := c.findClient(conn, clients, c.clientRef)
		return cl, "named by --client", "", "", err
	}
	// The owner of the block it runs in (or was given), else of the
	// focused one: an app connected now.
	if t, terr := c.target(tf, "", true); terr == nil {
		t.conn.Close()
		sessionID = t.session.ID
		if t.block != nil {
			blockID = str(t.block, "block_id")
			var d object
			_, derr := c.call(conn, "session.attach", object{"session_id": sessionID})
			if derr == nil {
				d, derr = c.call(conn, "session.describe_block", object{"session_id": sessionID, "block_id": blockID})
			}
			if derr == nil {
				if owner := str(asObject(d["block"]), "owner"); owner != "" {
					for _, x := range clients {
						if str(x, "client_id") == owner && shownClient(x, conn) {
							why = "the owner of the focused block"
							if deref(tf.block) != "" || os.Getenv("REX_BLOCK") != "" {
								why = "the owner of the block it runs in"
							}
							return x, why, sessionID, blockID, nil
						}
					}
				}
			}
		}
	}
	var apps []object
	for _, x := range clients {
		if shownClient(x, conn) {
			apps = append(apps, x)
		}
	}
	switch len(apps) {
	case 1:
		return apps[0], "the only app connected", sessionID, blockID, nil
	case 0:
		return nil, "", "", "", fmt.Errorf("no app is connected to open it on")
	}
	return nil, "", "", "", usageError{"several apps are connected, and none owns the block: name one with -C CLIENT (atlantis client ls)"}
}
