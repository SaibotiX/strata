package gnutella

// The messages of Gnutella's DHT: Mojito, a table of nodes of the Kademlia kind
// that travels in Gnutella's frame by packet (the Mojito message specification). Where that
// description and what gtk-gnutella nodes send differ, what nodes send decides.
//
// A message is 61 bytes of header and a body. The header is Gnutella's 23 bytes with the
// function 0x44, the version of the DHT where TTL and hops stand, and the length of
// everything behind those 23 bytes; then the kind of message, the sender as a contact
// (vendor, version, id, address), an instance, flags, and the length of an extension of
// the header, which nobody sends. Ports are big-endian here, where Gnutella's are not.
//
// strata sends one kind, FIND_VALUE_REQUEST, and reads its two answers: the values under
// the key, or the nodes the answerer knows nearest to it. It answers nothing.

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
)

const (
	dhtHeader = 61

	opFoundNodes  = 0x06 // FIND_NODE_RESPONSE: also the answer of a node without the value
	opFindValue   = 0x07 // FIND_VALUE_REQUEST
	opFoundValues = 0x08 // FIND_VALUE_RESPONSE

	// firewalled is the flag of a sender nobody can reach: "If a Host says it's firewalled
	// then DO NOT add it to your RouteTable" (Mojito message specification). strata says
	// so of itself in every message, which is true and keeps it out of every table.
	firewalled = 0x01

	// maxListed is the most contacts one answer is taken to name: Kademlia's k, 20, which
	// is what a node sends.
	maxListed = 20
	// maxValues is the most values, and the most further creators, one answer is taken
	// to hold: 16, the most values a node keeps under one key.
	maxValues = 16
	// maxValueData is the most a value holds: 512 bytes.
	maxValueData = 512
)

// vendor is who strata says it is where the DHT asks: four letters where Gnutella's
// programs write theirs. No known program uses "STRA", so they are nobody else's. The
// version behind them is the plugin's own, major and minor.
var vendor = [4]byte{'S', 'T', 'R', 'A'}

// valueALOC is the kind of value a program publishes under the SHA-1 of a file it shares:
// an alternate location.
var valueALOC = [4]byte{'A', 'L', 'O', 'C'}

// kuid is an id of the DHT: of a node, or the key of a value. The key a file is published
// under is its SHA-1 itself.
type kuid [20]byte

// contact is a node as an answer names it.
type contact struct {
	id   kuid
	addr netip.AddrPort
}

// findValue asks for the values of the kind ALOC under a key, or with a creator named for
// that creator's value alone. self is the id strata goes by in this call.
//
// The sender's address is left at nothing: strata does not know its own, a node answers
// to where the packet came from, and of a firewalled sender the port is not held against
// anything.
func findValue(id messageID, self, key kuid, creator *kuid) []byte {
	m := make([]byte, dhtHeader, dhtHeader+46)
	copy(m, id[:])
	m[16] = fnDHT
	m[17], m[18] = 0, 0 // the DHT's version, 0.0
	m[23] = opFindValue
	copy(m[24:28], vendor[:])
	m[28], m[29] = versionMajor, versionMinor
	copy(m[30:50], self[:])
	m[50] = 4 // an address of four bytes: 0.0.0.0, port 0
	m[57] = 0 // instance
	m[58] = firewalled
	m = append(m, key[:]...)
	if creator == nil {
		m = append(m, 0)
	} else {
		m = append(m, 1)
		m = append(m, creator[:]...)
	}
	m = append(m, valueALOC[:]...)
	binary.LittleEndian.PutUint32(m[19:], uint32(len(m)-headerSize))
	return m
}

// answer is one message of the DHT that came back.
type answer struct {
	op     byte
	sender kuid
	body   []byte
}

// readAnswer reads the header of a message of the DHT.
func readAnswer(packet []byte) (answer, bool) {
	head, ok := readHeader(packet)
	if !ok || head.function != fnDHT || len(packet) < dhtHeader || head.size != len(packet)-headerSize {
		return answer{}, false
	}
	a := answer{op: packet[23]}
	copy(a.sender[:], packet[30:50])
	// The sender's address is four or sixteen bytes; the header is 61 bytes with four.
	if packet[50] != 4 {
		return answer{}, false
	}
	extended := int(binary.BigEndian.Uint16(packet[59:61]))
	if extended > len(packet)-dhtHeader {
		return answer{}, false
	}
	a.body = packet[dhtHeader+extended:]
	return a, true
}

// readContact reads one contact: vendor, version, id, and an address with its length
// before it and its port behind it.
func readContact(b []byte) (contact, []byte, bool) {
	var c contact
	if len(b) < 27 {
		return c, nil, false
	}
	copy(c.id[:], b[6:26])
	size := int(b[26])
	if (size != 4 && size != 16) || len(b) < 27+size+2 {
		return c, nil, false
	}
	port := binary.BigEndian.Uint16(b[27+size:])
	if size == 4 {
		c.addr = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[27:31])), port)
	} // a node with an IPv6 address is read past: strata asks over IPv4 alone
	return c, b[27+size+2:], true
}

// readNodes reads the answer of a node that does not hold the key: a token, which is for
// storing and is read past, and the contacts it knows nearest to the key.
func readNodes(body []byte) ([]contact, bool) {
	if len(body) < 1 || len(body) < 2+int(body[0]) {
		return nil, false
	}
	listed := int(body[1+int(body[0])])
	rest := body[2+int(body[0]):]
	var list []contact
	for i := 0; i < listed && i < maxListed; i++ {
		c, after, ok := readContact(rest)
		if !ok {
			return list, false
		}
		rest = after
		if c.addr.IsValid() && c.addr.Port() != 0 {
			list = append(list, c)
		}
	}
	return list, true
}

// value is one value as a node holds it: who published it, under which key, of which
// kind, and its bytes.
type value struct {
	creator kuid
	key     kuid
	kind    [4]byte
	data    []byte
}

// readValues reads the answer of a node that holds the key: a load, the values it sends
// whole, and the creators of those it holds beside them.
func readValues(body []byte) (values []value, further []kuid, ok bool) {
	if len(body) < 5 {
		return nil, nil, false
	}
	whole := int(body[4])
	rest := body[5:]
	for i := 0; i < whole; i++ {
		creator, after, ok := readContact(rest)
		if !ok || len(after) < 28 {
			return values, nil, false
		}
		v := value{creator: creator.id}
		copy(v.key[:], after[:20])
		copy(v.kind[:], after[20:24])
		length := int(binary.BigEndian.Uint16(after[26:28]))
		if length > len(after)-28 {
			return values, nil, false
		}
		if length <= maxValueData {
			v.data = after[28 : 28+length]
		}
		rest = after[28+length:]
		if len(values) < maxValues {
			values = append(values, v)
		}
	}
	// The count of further creators may be missing: older gtk-gnutella versions left it
	// out, and that is taken as none.
	if len(rest) == 0 {
		return values, nil, true
	}
	named := int(rest[0])
	rest = rest[1:]
	if len(rest) < named*len(kuid{}) {
		return values, nil, false
	}
	for i := 0; i < named && i < maxValues; i++ {
		var id kuid
		copy(id[:], rest[i*len(id):])
		further = append(further, id)
	}
	return values, further, true
}

// location is what an ALOC value says: one program that shares the file.
type location struct {
	size    int64  // of the file; 0 where the value states none
	tth     string // the Tiger tree root in hex, where stated
	partial bool   // the program has only a part of the file ("avail")
}

// readLocation reads an ALOC value: a GGEP block with the keys "client-id", "firewalled",
// "port", "length" (the size, as "LF" writes it), "avail" (how much is there, set only
// when the file is partial), "tls", "ttroot" and "HNAME". It states no date.
func readLocation(data []byte) (location, bool) {
	if len(data) == 0 || data[0] != ggepMagic {
		return location{}, false
	}
	found, _, _ := readGGEP(data)
	var l location
	for _, e := range found {
		switch e.id {
		case "length":
			l.size, _ = ggepSize(e.data)
		case "avail":
			l.partial = true
		case "ttroot":
			if len(e.data) == 24 {
				l.tth = hex.EncodeToString(e.data)
			}
		}
	}
	return l, true
}
