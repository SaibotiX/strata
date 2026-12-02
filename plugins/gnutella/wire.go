package gnutella

// The frame every Gnutella message has, by connection and by packet alike, and the
// messages strata sends (Gnutella protocol 0.6 draft, 2.2.1): 23 bytes of header,
// then the payload. Numbers are little-endian unless a line here says otherwise.

import (
	"encoding/binary"

	"github.com/SaibotiX/strata/sdk"
)

const (
	headerSize = 23

	fnPing  = 0x00
	fnPong  = 0x01
	fnBye   = 0x02
	fnRoute = 0x30 // a query routing table, reset or patched (QRP)
	fnDHT   = 0x44 // a message of the DHT in Gnutella's frame
	fnQuery = 0x80
	fnHit   = 0x81
)

// messageID is the 16 bytes that name a message and that its answer echoes.
type messageID [16]byte

// header is the head of one message.
type header struct {
	id       messageID
	function byte
	ttl      byte
	hops     byte
	size     int // of the payload
}

// newID draws the id of a message strata sends. "Servents SHOULD store all 1's (0xff) in
// byte 8 of the GUID", which marks a program of today, and "all 0's in byte 15"; "the other
// bytes SHOULD have random values" (Gnutella 0.6 draft, 2.2.1). It is the one thing an
// answer is known by, so it is drawn: nobody who did not see the question can answer it.
func newID(h sdk.Host) messageID {
	var id messageID
	h.Random(id[:])
	id[8], id[15] = 0xFF, 0x00
	return id
}

// message frames a payload. Hops is always 0: strata relays nothing.
func message(id messageID, function, ttl byte, payload []byte) []byte {
	m := make([]byte, headerSize, headerSize+len(payload))
	copy(m, id[:])
	m[16], m[17], m[18] = function, ttl, 0
	binary.LittleEndian.PutUint32(m[19:], uint32(len(payload)))
	return append(m, payload...)
}

// readHeader reads the head of a message.
func readHeader(b []byte) (header, bool) {
	if len(b) < headerSize {
		return header{}, false
	}
	var h header
	copy(h.id[:], b)
	h.function, h.ttl, h.hops = b[16], b[17], b[18]
	size := binary.LittleEndian.Uint32(b[19:])
	if size > 1<<24 {
		return header{}, false
	}
	h.size = int(size)
	return h, true
}

// wanted says what a ping asks its host for beside the pong.
type wanted struct {
	hosts    bool // "SCP": hosts of the network, packed into "IPP"
	contacts bool // "DHTIPP": contacts of the DHT
}

// ping is a ping for a packet: TTL 1, and in a GGEP block what strata wants back.
//
// "SCP" carries one byte of flags. Bit 0 says the asker wants hosts with room for another
// ultrapeer; without it, hosts with room for a leaf, which is what strata comes as.
// "DHTIPP" carries the same flags, of which
// none applies. gtk-gnutella adds its vendor code ("VC") for a cache to group askers by:
// strata sends none, since nothing is asked that needs it.
func ping(id messageID, want wanted) []byte {
	var extensions []extension
	if want.hosts {
		extensions = append(extensions, extension{id: "SCP", data: []byte{0}})
	}
	if want.contacts {
		extensions = append(extensions, extension{id: "DHTIPP", data: []byte{0}})
	}
	var payload []byte
	if len(extensions) > 0 {
		payload = writeGGEP(extensions...)
	}
	return message(id, fnPing, 1, payload)
}

// Flags of a query, the first two bytes of its payload, in big-endian where the rest of
// Gnutella is not (the min_speed flags of a query).
const (
	// queryMarked says that the two bytes are flags and no speed. A word of zero is
	// dropped as ancient.
	queryMarked = 0x8000
	// queryFirewalled says that the asker cannot be connected to.
	queryFirewalled = 0x4000
)

// tellFirewalled is whether strata's queries say that it cannot be reached. It is true,
// because it is so: "To indicate that the query source is a firewalled servent, set bit
// 14" (the min_speed flags of a query), and strata takes no connection from anybody. It
// costs holders: one that is firewalled itself stays silent to such an asker, and an
// ultrapeer withholds such hits, since the two could not hand a file over, which strata
// never asks for. So the programs a search counts are a lower bound. The DHT counts such
// holders all the same: they publish there too.
const tellFirewalled = true

// queryTTL is how far a query may travel. An ultrapeer takes a leaf's number as the most
// its own search for the leaf goes (at most 5), and 4 is the network's usual TTL.
const queryTTL = 4

// query is a question by words: flags, the text, a zero byte, and no extension. No bit asks
// for answers out of band: those come by packet from the holders themselves, strangers
// whom strata never hears, and without the bit the ultrapeer routes every hit back over
// the connection.
func query(id messageID, text string) []byte {
	flags := uint16(queryMarked)
	if tellFirewalled {
		flags |= queryFirewalled
	}
	payload := make([]byte, 2, 3+len(text))
	binary.BigEndian.PutUint16(payload, flags)
	payload = append(payload, text...)
	payload = append(payload, 0)
	return message(id, fnQuery, queryTTL, payload)
}

// emptyTable is the query routing table of a leaf that shares nothing, as two messages: a
// reset to a table of 8 slots whose "infinity" is 2, as gtk-gnutella's own empty
// table is, and one patch that changes nothing: sequence 1 of 1,
// not compressed, four bits a slot. An ultrapeer then routes no query to strata, and does
// not count it among the leaves without a routing table, which are the first it drops
// when it runs out of room.
func emptyTable(h sdk.Host) []byte {
	reset := []byte{0x00, 8, 0, 0, 0, 2}
	patch := []byte{0x01, 1, 1, 0x00, 4, 0, 0, 0, 0}
	return append(message(newID(h), fnRoute, 1, reset), message(newID(h), fnRoute, 1, patch)...)
}

// bye is the last message of a connection: a code and a sentence. 200 is "exiting
// normally" (the Bye message specification, 2).
func bye(h sdk.Host) []byte {
	payload := []byte{200, 0}
	payload = append(payload, "Done asking"...)
	payload = append(payload, 0)
	return message(newID(h), fnBye, 1, payload)
}
