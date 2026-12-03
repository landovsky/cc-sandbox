//go:build !linux

// peercred_other.go: platforms without Linux's SO_PEERCRED give a connection no identity, so a wrapped
// server there refuses every caller (fail closed). Wrapped servers run on hp (Linux) only.

package mcp

import "net"

func peerUID(net.Conn) int { return -1 }
