package main

import (
	"net"
	"os"
	"strings"
)

// sdNotify sends a state line to systemd through $NOTIFY_SOCKET, for example
// "READY=1". It does nothing when the variable is not set.
func sdNotify(state string) error {
	addr := strings.TrimSpace(os.Getenv("NOTIFY_SOCKET"))
	if addr == "" {
		return nil
	}
	// An address starting with '@' is the abstract Unix socket namespace.
	if strings.HasPrefix(addr, "@") {
		addr = "\x00" + addr[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(state))
	return err
}
