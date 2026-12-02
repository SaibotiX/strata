package host

import "net/netip"

// notPublic lists the address ranges that are never out on the internet, beyond those the
// standard library already knows as loopback, private, link-local or multicast.
var notPublic = prefixes(
	"0.0.0.0/8",       // "this network"
	"100.64.0.0/10",   // carrier-grade NAT: a provider's inside
	"192.0.0.0/24",    // protocol assignments
	"192.0.2.0/24",    // documentation
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"240.0.0.0/4",     // reserved, and the broadcast address
	"2001:db8::/32",   // documentation
	"fec0::/10",       // site-local, deprecated
)

var (
	nat64     = netip.MustParsePrefix("64:ff9b::/96") // IPv4 reached through an IPv6-only network
	sixToFour = netip.MustParsePrefix("2002::/16")    // IPv4 tunnelled in IPv6
)

func prefixes(texts ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(texts))
	for i, text := range texts {
		out[i] = netip.MustParsePrefix(text)
	}
	return out
}

// IsPublic reports whether an address is out on the internet, as opposed to this computer,
// the home or office network around it, or a range that is never routed. A plugin that was
// only granted public reach must never be connected to anything else: a router's settings
// page, a printer, a database on localhost.
func IsPublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	// Addresses that carry an IPv4 address inside are as public as that address.
	raw := ip.As16()
	switch {
	case nat64.Contains(ip):
		return IsPublic(netip.AddrFrom4([4]byte(raw[12:16])))
	case sixToFour.Contains(ip):
		return IsPublic(netip.AddrFrom4([4]byte(raw[2:6])))
	}
	return true
}
