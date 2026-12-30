//go:build darwin || linux

package procident

import (
	"fmt"
	"net"
	"os"
	"syscall"

	kituds "github.com/bonjoski/kit/uds"
)

// VerifyUnixPeerUID verifies via kernel LOCAL_PEERCRED/SO_PEERCRED that the peer
// on a Unix domain socket matches the current effective user ID.
func VerifyUnixPeerUID(conn net.Conn) error {
	cred, err := kituds.GetPeerCred(conn)
	if err != nil {
		return err
	}
	euid := os.Geteuid()
	if euid < 0 || int64(cred.UID) != int64(euid) {
		return fmt.Errorf("%w: peer uid=%d, want euid=%d", kituds.ErrUnauthorizedPeer, cred.UID, euid)
	}
	return nil
}

// IsOwnedByCurrentUser reports whether fi is owned by the current effective UID (or root).
func IsOwnedByCurrentUser(fi os.FileInfo) bool {
	if fi == nil {
		return false
	}
	if stat, ok := fi.Sys().(*syscall.Stat_t); ok {
		euid := os.Geteuid()
		if euid < 0 {
			return false
		}
		return int64(stat.Uid) == int64(euid) || euid == 0
	}
	return true
}
