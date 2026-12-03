// policy.go is where the egress door decides which destination a web CONNECT may reach. It exists
// because the web route is open by decision (Q19, 455v): any public host on 443 is allowed, so the
// door's whole job is to keep "public" honest. That means no private, tailnet, loopback,
// link-local or node address, judged on the RESOLVED address and never on the name (DNS
// rebinding), plus a small fixed deny list of paste sites, gists and URL shorteners. A profile may
// narrow the route to an allow list of names (CheckWeb, #5qvc); the open route stays the default.

package egress

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/landovsky/cc-sandbox/internal/profile"
)

// DefaultDeny is the built-in deny list (decision 455v): places made for dropping text where anyone
// can pick it up, and URL shorteners that hide where a link goes. A name matches itself and every
// subdomain. --deny-file replaces this list; `ccsbx egress --print-deny` shows the one in force.
var DefaultDeny = []string{
	// gists
	"gist.github.com", "gist.githubusercontent.com",
	// paste sites
	"pastebin.com", "pastebin.pl", "paste.ee", "paste.rs", "pastes.io", "hastebin.com", "hastebin.skyra.pw",
	"dpaste.com", "dpaste.org", "rentry.co", "rentry.org", "privatebin.net", "controlc.com", "justpaste.it",
	"ghostbin.com", "ghostbin.co", "termbin.com", "ix.io", "sprunge.us", "0x0.st", "transfer.sh",
	"paste.mozilla.org", "pastie.io", "katb.in", "bpa.st", "glot.io", "jsfiddle.net", "codepen.io",
	"webhook.site", "requestbin.com", "pipedream.net",
	// URL shorteners
	"bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "is.gd", "v.gd", "ow.ly", "buff.ly",
	"rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "t.ly", "rb.gy", "s.id", "short.io", "bl.ink",
	"lnkd.in", "trib.al", "shorturl.com",
}

// forbidden are the address blocks that are never "public", whatever the deny list says. IPv4 forms
// hidden in IPv6 (mapped, compatible, 6to4, NAT64, Teredo) are refused too, so a private IPv4 can't
// be reached by spelling it as IPv6.
var forbidden = mustPrefixes(
	// IPv4
	"0.0.0.0/8",       // "this network"
	"10.0.0.0/8",      // RFC 1918
	"100.64.0.0/10",   // CGNAT, and the tailnet (100.x)
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link-local, cloud metadata
	"172.16.0.0/12",   // RFC 1918 (docker bridges live here)
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // TEST-NET-1
	"192.88.99.0/24",  // 6to4 relay anycast
	"192.168.0.0/16",  // RFC 1918
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved, broadcast
	// IPv6
	"::/96",          // unspecified, loopback, IPv4-compatible
	"::ffff:0:0/96",  // IPv4-mapped (unmapped first anyway)
	"64:ff9b::/96",   // NAT64
	"64:ff9b:1::/48", // local NAT64
	"100::/64",       // discard
	"2001::/32",      // Teredo
	"2001:db8::/32",  // documentation
	"2002::/16",      // 6to4
	"fc00::/7",       // unique local (the tailnet's fd7a:115c:a1e0::/48 is in here)
	"fe80::/10",      // link-local
	"fec0::/10",      // site-local (deprecated)
	"ff00::/8",       // multicast
)

// global6 is IPv6 global unicast; nothing outside it is a public web host.
var global6 = netip.MustParsePrefix("2000::/3")

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Policy is the destination rule of the web route.
type Policy struct {
	// Deny is the host deny list: lower-case names, each matching itself and its subdomains.
	Deny []string
	// DenyNets are extra blocks refused on top of the built-in ones (--deny-cidr).
	DenyNets []netip.Prefix
	// NodeNets returns the node's own interface networks (default: every interface address with its
	// on-link prefix). An address in any of them is refused: the node itself, and its LAN neighbours
	// even when the LAN prefix is a public one (an ISP IPv6 /64). An error refuses the CONNECT: a door
	// that can't tell its own networks must not guess (inv 17).
	NodeNets func() ([]netip.Prefix, error)
}

// Refusal is a policy "no". Why is the log's result field.
type Refusal struct{ Why, Detail string }

func (r *Refusal) Error() string { return r.Why + ": " + r.Detail }

func refuse(why, f string, a ...any) error { return &Refusal{why, fmt.Sprintf(f, a...)} }

// hostRe is a DNS name: letters, digits, hyphens and dots, no empty label (the same shape fwd accepts).
var hostRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

// Target parses a CONNECT request-target. It returns the lower-case host without a trailing dot
// (or the IP literal, unmapped) and refuses any port but 443 (decision 455v: the web is HTTPS).
func Target(rt string) (host string, ip netip.Addr, err error) {
	h, port, e := net.SplitHostPort(rt)
	if e != nil || h == "" {
		return "", netip.Addr{}, refuse("refused-target", "not host:port")
	}
	if port != "443" {
		return "", netip.Addr{}, refuse("refused-port", "only port 443, got %q", port)
	}
	if a, e := netip.ParseAddr(h); e == nil {
		if a.Zone() != "" {
			return "", netip.Addr{}, refuse("refused-target", "zoned address")
		}
		a = a.Unmap()
		return a.String(), a, nil
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if len(h) > 253 || !hostRe.MatchString(h) {
		return "", netip.Addr{}, refuse("refused-target", "not a host name")
	}
	return h, netip.Addr{}, nil
}

// CheckWeb applies the session profile's web mode (#5qvc): open passes; allowlist passes only a
// name on its list, never an IP literal (lit valid). The deny list and address checks are separate.
func CheckWeb(prof *profile.Profile, host string, lit netip.Addr) error {
	if prof.WebMode() == profile.WebOpen {
		return nil
	}
	if lit.IsValid() {
		return refuse("refused-allowlist", "profile %s is allowlist: an IP literal is on no list", prof.Name)
	}
	if !prof.WebAllows(host) {
		return refuse("refused-allowlist", "not on profile %s's web allow list", prof.Name)
	}
	return nil
}

// CheckHost refuses a name on the deny list. IP literals are not checked here (they get CheckAddrs).
func (p *Policy) CheckHost(host string) error {
	for _, d := range p.Deny {
		if host == d || strings.HasSuffix(host, "."+d) {
			return refuse("refused-deny-list", "%s is on the deny list (%s)", host, d)
		}
	}
	return nil
}

// CheckAddrs refuses unless EVERY address is public. One private answer among public ones is a
// rebinding attempt or a misconfigured name, and neither should be dialled.
func (p *Policy) CheckAddrs(addrs []netip.Addr) error {
	if len(addrs) == 0 {
		return refuse("refused-resolve", "no address")
	}
	nodes, err := p.nodeNets()
	if err != nil {
		return refuse("refused-node-addrs", "cannot list the node's own addresses: %v", err)
	}
	for _, a := range addrs {
		if err := p.checkAddr(a, nodes); err != nil {
			return err
		}
	}
	return nil
}

func (p *Policy) checkAddr(a netip.Addr, nodes []netip.Prefix) error {
	a = a.WithZone("").Unmap()
	if !a.IsValid() {
		return refuse("refused-private", "invalid address")
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return refuse("refused-private", "%s is not a public address", a)
	}
	if a.Is6() && !global6.Contains(a) { // RFC 2765/6052-style and other odd spellings live outside 2000::/3
		return refuse("refused-private", "%s is outside IPv6 global unicast 2000::/3", a)
	}
	for _, n := range forbidden {
		if n.Contains(a) {
			return refuse("refused-private", "%s is in %s", a, n)
		}
	}
	for _, n := range p.DenyNets {
		if n.Contains(a) {
			return refuse("refused-private", "%s is in --deny-cidr %s", a, n)
		}
	}
	for _, n := range nodes {
		if n.Contains(a) {
			return refuse("refused-private", "%s is on this node's own network %s", a, n)
		}
	}
	return nil
}

func (p *Policy) nodeNets() ([]netip.Prefix, error) {
	if p.NodeNets != nil {
		return p.NodeNets()
	}
	return InterfaceNets()
}

// InterfaceNets lists this node's interface networks (address + on-link prefix, masked).
func InterfaceNets() ([]netip.Prefix, error) {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, a := range as {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		x, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			continue
		}
		x = x.Unmap()
		ones, _ := n.Mask.Size()
		if x.Is4() && ones > 32 {
			ones -= 96
		}
		if pf, err := x.Prefix(ones); err == nil {
			out = append(out, pf, netip.PrefixFrom(x, x.BitLen()))
		}
	}
	return out, nil
}

// ParseDeny reads a deny file: one name per line, '#' starts a comment, blank lines are skipped.
// A name is lower-cased and must look like a host name, so a typo can't silently match nothing.
func ParseDeny(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(line)), ".")
		if line == "" {
			continue
		}
		if !hostRe.MatchString(line) {
			return nil, fmt.Errorf("line %d: %q is not a host name", n, line)
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

// ParseCIDRs reads a comma-separated list of prefixes for --deny-cidr.
func ParseCIDRs(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, errors.New("--deny-cidr: " + err.Error())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}
