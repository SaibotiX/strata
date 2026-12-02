package gnutella

// What a pong says: whether its host is an ultrapeer with room, and whom else it names.
//
// A pong is the header, 14 bytes (port, address, files and kilobytes shared) and a GGEP
// block (Gnutella 0.6 draft, 2.2.3). Four extensions matter:
//
//   - "UP": the host is an ultrapeer; three bytes, of which the second is the number of
//     leaves it has room for.
//   - "DHT": the host is a node of the DHT; three bytes, a version and a mode, of which 1 is
//     "active": only such a node is asked by others.
//   - "IPP": hosts, six bytes each, four of address and two of port, little-endian. In
//     answer to "SCP" they are hosts of the network, 30 at most.
//   - "DHTIPP": contacts of the DHT in the same form, 10 at most. gtk-gnutella writes
//     those under the name "IPP" too: asked for both, it sends two "IPP", the hosts first
//     and the contacts second. So what an "IPP" holds is told by what was asked and by its
//     place; where one list comes for two that were asked for, it is taken as both.

import (
	"encoding/binary"
	"net/netip"
)

const (
	pongBody = 14
	// maxHosts and maxContacts are the most one pong is taken to name.
	maxHosts    = 30
	maxContacts = 10
)

// pong is what one pong said.
type pong struct {
	ultrapeer bool
	room      int  // leaves it has room for, where it is an ultrapeer
	dht       bool // it is an active node of the DHT, at the same address
	hosts     []netip.AddrPort
	contacts  []netip.AddrPort
}

// readPong reads a pong that answers a ping which asked for want. It returns false for
// anything that is no pong.
func readPong(packet []byte, want wanted) (pong, bool) {
	head, ok := readHeader(packet)
	if !ok || head.function != fnPong || head.size != len(packet)-headerSize || head.size < pongBody {
		return pong{}, false
	}
	var p pong
	rest := packet[headerSize+pongBody:]
	if len(rest) == 0 || rest[0] != ggepMagic {
		return p, true // a pong without extensions: alive, and says no more
	}
	extensions, _, _ := readGGEP(rest)
	var lists [][]byte // every "IPP", in the order they stand
	for _, e := range extensions {
		switch e.id {
		case "UP":
			if len(e.data) >= 3 {
				p.ultrapeer, p.room = true, int(e.data[1])
			}
		case "DHT":
			p.dht = len(e.data) >= 3 && e.data[2] == 1
		case "DHTIPP":
			p.contacts = append(p.contacts, packed(e.data, maxContacts-len(p.contacts))...)
		case "IPP":
			lists = append(lists, e.data)
		}
	}
	switch {
	case len(lists) == 0:
	case want.hosts && want.contacts && len(lists) == 1 && len(p.contacts) == 0:
		// One list where two were asked for: the host knows no ultrapeer, or no node, and
		// nothing says which (a gtk-gnutella that knows no other ultrapeer answers so). A node
		// of the DHT is a Gnutella host at the same address, and most ultrapeers are nodes:
		// the list is taken as both, and whoever is not what it is asked as stays silent.
		p.hosts = packed(lists[0], maxHosts)
		p.contacts = packed(lists[0], maxContacts)
	case want.hosts:
		p.hosts = packed(lists[0], maxHosts)
		if want.contacts && len(lists) > 1 {
			p.contacts = append(p.contacts, packed(lists[1], maxContacts-len(p.contacts))...)
		}
	case want.contacts:
		p.contacts = append(p.contacts, packed(lists[0], maxContacts-len(p.contacts))...)
	}
	return p, true
}

// packed reads addresses of six bytes each, at most most of them. A list whose length is
// no multiple of six is no list, and an address without a port is none.
func packed(b []byte, most int) []netip.AddrPort {
	if len(b)%6 != 0 {
		return nil
	}
	var list []netip.AddrPort
	for ; len(b) >= 6 && len(list) < most; b = b[6:] {
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[:4])), binary.LittleEndian.Uint16(b[4:]))
		if addr.Port() != 0 && addr.Addr().IsValid() && !addr.Addr().IsUnspecified() {
			list = append(list, addr)
		}
	}
	return list
}
