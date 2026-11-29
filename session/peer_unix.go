//go:build unix

package session

import (
	"net"

	"github.com/go-authn/peercred"
)

// peerUIDOf is the user ID of the process at the other end of c, as the kernel
// recorded it (github.com/go-authn/peercred: SO_PEERCRED, LOCAL_PEERCRED). Any
// failed or unsupported lookup is an error, and authorize refuses on an error.
func peerUIDOf(c net.Conn) (int, error) {
	uid, err := peercred.UID(c)
	return int(uid), err
}
