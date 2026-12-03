//go:build linux

// peer_linux.go reads the uid of the process on the other end of a unix socket (SO_PEERCRED). It exists
// as its own file because that call is Linux-only; every verb of the policy server is gated on it (P3).
package server

import (
	"net"
	"os"
	"syscall"
)

func peerUID(c net.Conn) (int, bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1, false
	}
	var cred *syscall.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || serr != nil || cred == nil {
		return -1, false
	}
	return int(cred.Uid), true
}

func fileUID(st os.FileInfo) (int, bool) {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid), true
	}
	return 0, false
}
