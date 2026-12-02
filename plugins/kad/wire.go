package kad

// The wire of Kad: one UDP packet is a protocol byte, an opcode and a payload, with no
// length. Follows the Kad protocol as aMule and eMule implement it; no code is copied.

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// protoPlain begins a packet whose payload follows as it is; protoPacked one whose
	// payload is packed with zlib, which a node does with every answer above 200 bytes
	// that gets smaller by it.
	protoPlain  = 0xE4
	protoPacked = 0xE5

	// The four requests this plugin sends, and the three answers it reads (Kad 2 opcodes).
	// It sends nothing else: no hello, no
	// ping, no publish. None of the four carries an id of the asker.
	opBootstrapReq    = 0x01
	opBootstrapRes    = 0x09
	opLookupReq       = 0x21 // KADEMLIA2_REQ
	opLookupRes       = 0x29 // KADEMLIA2_RES
	opSearchKeyReq    = 0x33
	opSearchSourceReq = 0x34
	opSearchRes       = 0x3B

	// findValue is the type of a lookup that goes before a search: how many contacts the
	// node is asked for. An answer that lists more is dropped whole.
	findValue = 2
	// findMore is the type of the one lookup that widens a walk whose two nearest nodes
	// stayed silent: eleven contacts.
	findMore = 11

	// contactSize is one contact in an answer: id 16, address 4, UDP port 2, TCP port 2,
	// Kad version 1.
	contactSize = 25
)

// id is a number of 128 bits: the id of a node, the eD2k hash of a file, the MD4 of a
// word. It is held most significant byte first, which for a hash is the digest as it is
// written. On the wire it is four 32-bit numbers, each little-endian, stored in
// big-endian order: every group of four bytes is reversed.
type id [16]byte

// swap turns the held form into the wire form, and back.
func swap(b []byte) (out id) {
	for i := 0; i < 16; i += 4 {
		out[i], out[i+1], out[i+2], out[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	return out
}

// wire is the id as it travels.
func (a id) wire() []byte { w := swap(a[:]); return w[:] }

func (a id) String() string { return hex.EncodeToString(a[:]) }

// parseID reads 32 hex digits in lower case, as strata writes a name.
func parseID(text string) (id, bool) {
	var a id
	if len(text) != 32 || strings.ToLower(text) != text {
		return a, false
	}
	if _, err := hex.Decode(a[:], []byte(text)); err != nil {
		return a, false
	}
	return a, true
}

// distance is how far two ids are apart: their XOR, compared as a number.
func distance(a, b id) (d id) {
	for i := range a {
		d[i] = a[i] ^ b[i]
	}
	return d
}

// tolerance is how near the id of a node must be to a key for the node to be asked for
// what lies under it: the top 32 bits of the distance at most 2^24. A publisher stores under the same rule, so nothing
// lies further out.
const tolerance = 1 << 24

func (d id) near() bool { return binary.BigEndian.Uint32(d[:4]) <= tolerance }

// contact is a node as a list names it.
type contact struct {
	id      id
	addr    netip.AddrPort
	version byte
}

// usable says whether a contact is one a walk may write to, as far as the plugin can tell
// before the host does: Kad of version 2 or later (Kad 1 nodes are no longer accepted), a
// port, no DNS port of a node too old to obfuscate, and an address that is somebody's. Whether the address is out on the
// internet is the host's to say, and it says so when the packet is to be sent.
func (c contact) usable() bool {
	a := c.addr.Addr()
	return c.version > 1 && c.addr.Port() != 0 && !(c.addr.Port() == 53 && c.version <= 5) &&
		a.Is4() && !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() && !a.IsLinkLocalUnicast()
}

// reader takes fields off a payload and never reads past its end: short says that a
// field was not all there, and everything read from then on is zero.
type reader struct {
	b     []byte
	short bool
}

func (r *reader) take(n int) []byte {
	if n < 0 || n > len(r.b) {
		r.short, r.b = true, nil
		return make([]byte, min(max(n, 0), math.MaxUint16))
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u8() byte    { return r.take(1)[0] }
func (r *reader) u16() uint16 { return binary.LittleEndian.Uint16(r.take(2)) }
func (r *reader) u32() uint32 { return binary.LittleEndian.Uint32(r.take(4)) }
func (r *reader) u64() uint64 { return binary.LittleEndian.Uint64(r.take(8)) }
func (r *reader) id() id      { return swap(r.take(16)) }

// contact reads one contact of an answer or a list. An address is a 32-bit number
// written little-endian, so its four bytes stand backwards: 203.0.113.5 travels as 05 71 00 CB.
func (r *reader) contact() contact {
	c := contact{id: r.id()}
	a := r.take(4)
	port := r.u16()
	r.take(2) // the TCP port: strata connects to nobody
	c.version = r.u8()
	c.addr = netip.AddrPortFrom(netip.AddrFrom4([4]byte{a[3], a[2], a[1], a[0]}), port)
	return c
}

// unframe returns the opcode and the payload of a packet, unpacked. ok is false for
// everything that is no plain Kad packet: too short, another protocol byte (an obfuscated
// packet begins with a random one), or packed bytes that do not unpack within the bound.
// A node gives a packed packet ten times its length and 300 bytes to unpack to, and so
// does this.
func unframe(packet []byte) (op byte, payload []byte, ok bool) {
	if len(packet) < 2 {
		return 0, nil, false
	}
	switch packet[0] {
	case protoPlain:
		return packet[1], packet[2:], true
	case protoPacked:
		room := int64(len(packet))*10 + 300
		z, err := zlib.NewReader(bytes.NewReader(packet[2:]))
		if err != nil {
			return 0, nil, false
		}
		payload, err = io.ReadAll(io.LimitReader(z, room+1))
		if err != nil || int64(len(payload)) > room {
			return 0, nil, false
		}
		return packet[1], payload, true
	}
	return 0, nil, false
}

// bootstrapRequest asks a node for contacts to start from. It has no payload.
func bootstrapRequest() []byte { return []byte{protoPlain, opBootstrapReq} }

// lookupRequest asks a node for the contacts it knows nearest a target: the type, which
// is how many it is asked for, the target, and the id of the node it is sent to, without
// which the node does not answer: it checks that it is the node meant.
func lookupRequest(target, receiver id, most byte) []byte {
	p := append(make([]byte, 0, 35), protoPlain, opLookupReq, most)
	p = append(p, target.wire()...)
	return append(p, receiver.wire()...)
}

// sourceRequest asks a node who published itself as a source of the file with this hash:
// the target, a start position of 0, and the file's size, by which the node filters; a
// size of 0 matches every size.
func sourceRequest(target id, size uint64) []byte {
	p := append(make([]byte, 0, 28), protoPlain, opSearchSourceReq)
	p = append(p, target.wire()...)
	p = binary.LittleEndian.AppendUint16(p, 0)
	return binary.LittleEndian.AppendUint64(p, size)
}

// keyRequest asks a node which files were published under a word: the target and a start
// position of 0. With other words to filter by, the start position has its top bit set
// and a search tree follows: here always one text term (01, then the text with its length
// before it), whose words the node wants all to occur in a file's name.
func keyRequest(target id, others string) []byte {
	p := append(make([]byte, 0, 23+len(others)), protoPlain, opSearchKeyReq)
	p = append(p, target.wire()...)
	if others == "" {
		return binary.LittleEndian.AppendUint16(p, 0)
	}
	p = binary.LittleEndian.AppendUint16(p, 0x8000)
	p = append(p, 0x01)
	p = binary.LittleEndian.AppendUint16(p, uint16(len(others)))
	return append(p, others...)
}

// readBootstrap reads the answer to a bootstrap request: the id of the node that
// answers, its TCP port, its Kad version, a count, and that many contacts (at most 20).
// An answer whose length
// is not what its count says is no answer.
func readBootstrap(payload []byte) (sender id, version byte, listed []contact, ok bool) {
	r := reader{b: payload}
	sender = r.id()
	r.take(2)
	version = r.u8()
	count := int(r.u16())
	if r.short || len(r.b) != count*contactSize {
		return sender, 0, nil, false
	}
	for range count {
		listed = append(listed, r.contact())
	}
	return sender, version, listed, true
}

// readLookup reads the answer to a lookup: the target it answers, a count, and that many
// contacts. ok is false for an answer of another length than its count says, or one that
// lists more than the most that were asked for: such an answer is dropped whole, as aMule
// drops it.
func readLookup(payload []byte, most int) (target id, listed []contact, ok bool) {
	r := reader{b: payload}
	target = r.id()
	count := int(r.u8())
	if r.short || len(r.b) != count*contactSize || count > most {
		return target, nil, false
	}
	for range count {
		listed = append(listed, r.contact())
	}
	return target, listed, true
}

// The tags of an entry that this plugin reads. Every other tag
// is read past. The tags that hold a source's address and ports (0xFA to 0xFE) are among
// those: whose they are is nothing strata reads, keeps or shows.
const (
	tagFileName    = 0x01 // text
	tagFileSize    = 0x02 // a number, or eight bytes from an old node
	tagPublishInfo = 0x33 // a number: names, publishers and trust, as the indexing node counts
	tagSourceType  = 0xFF // a number: how a source can be reached
)

// maxTitle bounds the name of a file as it is shown, in characters.
const maxTitle = 240

// entry is one result of a search answer: under a file's hash one program that
// published itself as a source, under a word's hash one file.
type entry struct {
	answer id // the publisher's id, or the file's eD2k hash
	name   string
	size   int64 // 0 where the entry states none
	// publishers is how many addresses published a file under the word at the node that
	// answers, by that node's count; 0 where it does not say.
	publishers int
	sourceType int // 0 where the entry states none
}

// readSearch reads one packet of a search answer: the id of the node that answers, the
// target, a count, and that many entries, each an id and a list of tags. An entry that breaks off, or holds a tag of a type nobody knows, ends the packet there:
// a tag has no length, so nothing behind it can be found. What was read before stands,
// and whole says whether the packet was read to its end. ok is false where not even the
// head is there.
func readSearch(payload []byte) (target id, entries []entry, whole, ok bool) {
	r := reader{b: payload}
	r.take(16) // who answers: the address it was asked at says that
	target = r.id()
	count := int(r.u16())
	if r.short {
		return target, nil, false, false
	}
	// An entry is at least an id and the count of its tags: no count can ask for more
	// entries than the packet has room for.
	if count > len(r.b)/17 {
		count = len(r.b) / 17
	}
	for range count {
		e := entry{answer: r.id()}
		tags := int(r.u8())
		if r.short {
			return target, entries, false, true
		}
		for range tags {
			if !r.tag(&e) {
				return target, entries, false, true
			}
		}
		entries = append(entries, e)
	}
	return target, entries, len(r.b) == 0, true
}

// tag reads one tag into an entry: a type, a name with its length before it, and a value
// whose form the type says. It returns
// false for a type it does not know, and where the tag is not all there.
func (r *reader) tag(e *entry) bool {
	kind := r.u8()
	name := r.take(int(r.u16()))
	var (
		num    uint64
		isNum  bool
		text   []byte
		isText bool
		blob   []byte
	)
	switch kind {
	case 0x01: // a hash
		r.take(16)
	case 0x02:
		text, isText = r.take(int(r.u16())), true
	case 0x03:
		num, isNum = uint64(r.u32()), true
	case 0x04: // a float
		r.take(4)
	case 0x08:
		num, isNum = uint64(r.u16()), true
	case 0x09:
		num, isNum = uint64(r.u8()), true
	case 0x0A: // bytes with their length before them, in one byte
		blob = r.take(int(r.u8()))
	case 0x0B:
		num, isNum = r.u64(), true
	default:
		return false
	}
	if r.short {
		return false
	}
	if len(name) != 1 {
		return true // a tag with a name in letters: none is read here
	}
	switch {
	case name[0] == tagFileName && isText:
		e.name = clean(text, maxTitle)
	case name[0] == tagFileSize && isNum && num <= math.MaxInt64:
		e.size = int64(num)
	case name[0] == tagFileSize && len(blob) == 8: // a 64-bit size sent as a blob by Kad 1.0
		if n := binary.LittleEndian.Uint64(blob); n <= math.MaxInt64 {
			e.size = int64(n)
		}
	case name[0] == tagPublishInfo && isNum:
		// 32 bits: name count (8), publishers (8), trust value times 100 (16)
		e.publishers = int(num >> 16 & 0xFF)
	case name[0] == tagSourceType && isNum:
		e.sourceType = int(min(num, 0xFF))
	}
	return true
}

// clean makes bytes from a stranger fit to show: UTF-8 (bytes that are none are read as
// ISO 8859-1, as old programs wrote them), on one line, without characters that print
// nothing, and no longer than most characters.
func clean(raw []byte, most int) string {
	var b strings.Builder
	if utf8.Valid(raw) {
		b.Write(raw)
	} else {
		for _, c := range raw {
			b.WriteRune(rune(c))
		}
	}
	text := strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, b.String())
	text = strings.Join(strings.Fields(text), " ")
	if utf8.RuneCountInString(text) > most {
		text = string([]rune(text)[:most]) + "…"
	}
	return text
}
