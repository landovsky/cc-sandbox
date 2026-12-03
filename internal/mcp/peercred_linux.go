// peercred_linux.go reads the uid on the other end of a unix socket (SO_PEERCRED). It exists because a
// wrapped server's socket must answer only the endpoint's uid: the kernel supplies the answer, so a
// local user can't claim to be the endpoint and skip the policy check.

package mcp

import (
	"net"
	"syscall"
)

// peerUID returns the connecting process's uid, or -1.
func peerUID(c net.Conn) int {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1
	}
	uid := -1
	_ = raw.Control(func(fd uintptr) {
		if cr, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
			uid = int(cr.Uid)
		}
	})
	return uid
}
