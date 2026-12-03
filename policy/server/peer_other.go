//go:build !linux

// peer_other.go: no SO_PEERCRED here, so every caller is unknown and every verb is refused (fail
// closed). The policy server runs on Linux hosts only; this file only keeps the module building.
package server

import (
	"net"
	"os"
)

func peerUID(net.Conn) (int, bool)    { return -1, false }
func fileUID(os.FileInfo) (int, bool) { return 0, false }
