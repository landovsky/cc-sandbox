// peer.go finds the uid that owns the client end of a loopback TCP connection, from /proc/net/tcp
// and /proc/net/tcp6. It exists so the log of an unfenced call names the hp user behind it (D4: all
// unfenced callers are one principal, "hp-host", but the audit line still records the uid), and so
// --local-uids can refuse callers that are not the hp agents' user.

package mcp

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// procNet is where the socket tables are read; tests point it elsewhere.
var procNet = "/proc/net"

// PeerUID returns the uid owning the socket whose local address is client and whose remote address
// is server (the client end of our accepted connection), or -1 when it can't be found.
func PeerUID(client, server netip.AddrPort) int {
	for _, f := range []string{"tcp", "tcp6"} {
		if uid := scanTable(procNet+"/"+f, client, server); uid >= 0 {
			return uid
		}
	}
	return -1
}

func scanTable(path string, client, server netip.AddrPort) int {
	f, err := os.Open(path)
	if err != nil {
		return -1
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 8 {
			continue
		}
		l, ok1 := parseProcAddr(fl[1])
		r, ok2 := parseProcAddr(fl[2])
		if !ok1 || !ok2 || !sameAddr(l, client) || !sameAddr(r, server) {
			continue
		}
		uid, err := strconv.Atoi(fl[7])
		if err != nil {
			return -1
		}
		return uid
	}
	return -1
}

// sameAddr compares with IPv4-mapped IPv6 unmapped, since a tcp6 socket may carry a v4 peer.
func sameAddr(a, b netip.AddrPort) bool {
	return a.Port() == b.Port() && a.Addr().Unmap() == b.Addr().Unmap()
}

// parseProcAddr reads "0100007F:1F90": the address as 32-bit words in host byte order, the port
// big-endian hex.
func parseProcAddr(s string) (netip.AddrPort, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(h)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	b := make([]byte, len(raw))
	// /proc prints each word as the hex of its host-order value, so raw holds the big-endian digits
	// of that value; reading them back as big-endian then writing native undoes it.
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	a, ok := netip.AddrFromSlice(b)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a, uint16(port)), true
}
