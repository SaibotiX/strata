package ed2k

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// The frame every eD2k message travels in, client to server and back (eMule Protocol
// Specification, section 6.1.2): one byte of protocol, the length of what follows as four
// bytes, one byte of opcode, the body. All numbers are little-endian. A server may send a
// frame "packed": the protocol byte is then 0xD4 and the body, not the opcode, is a zlib
// stream. It does so only to a client whose login claimed to read that.
const (
	protoPlain  = 0xE3
	protoPacked = 0xD4
)

// The opcodes this plugin sends or reads. Every other opcode a server sends is skipped by
// its length.
const (
	opLogin        = 0x01 // > user hash, client id, port, tags
	opReject       = 0x05 // < the server rejected the last message
	opGetServers   = 0x14 // > asks for the server's list, which it answers with its name too
	opSearch       = 0x16 // > a search expression
	opSearchResult = 0x33 // < a list of files
	opStatus       = 0x34 // < users and files the server counts
	opMessage      = 0x38 // < text for people
	opIDChange     = 0x40 // < the login was accepted: the client's id
	opIdent        = 0x41 // < the server's name and description
)

// Bounds on what is read from a server: far above what a search answer takes, far below
// what would matter.
const (
	// maxPacket is the longest frame read; a longer one ends the session.
	maxPacket = 256 << 10
	// maxUnpacked is the most a packed frame may unpack to: the bound against a zip bomb.
	maxUnpacked = 512 << 10
	// maxSession is the most bytes read from one server in one session, all frames together.
	maxSession = 1 << 20
)

// errTooMuch is returned by a reader that was asked for more than a bound allows.
var errTooMuch = errors.New("more than strata reads")

// errUnreadable says a packet does not have the form its protocol byte or opcode promises.
var errUnreadable = errors.New("an answer strata cannot read")

// errNotED2K says a frame began with a protocol byte no eD2k server sends.
var errNotED2K = errors.New("not an eD2k packet")

// frame builds one plain frame.
func frame(op byte, body []byte) []byte {
	out := make([]byte, 6, 6+len(body))
	out[0] = protoPlain
	binary.LittleEndian.PutUint32(out[1:], uint32(len(body)+1))
	out[5] = op
	return append(out, body...)
}

// packet is one frame as read: its opcode and its body, unpacked.
type packet struct {
	op   byte
	body []byte
}

// readPacket reads one frame from r. It never allocates more than maxPacket for the frame
// and maxUnpacked for what a packed one holds, whatever the length field says.
func readPacket(r io.Reader) (packet, error) {
	var head [6]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return packet{}, err
	}
	proto, length, op := head[0], binary.LittleEndian.Uint32(head[1:5]), head[5]
	if proto != protoPlain && proto != protoPacked {
		return packet{}, fmt.Errorf("%w: it begins with the byte 0x%02X", errNotED2K, proto)
	}
	if length == 0 {
		return packet{}, fmt.Errorf("%w: its length is 0, which leaves no room for the opcode it carries", errNotED2K)
	}
	if length-1 > maxPacket {
		return packet{}, fmt.Errorf("a packet of %d bytes, %w (%d KiB)", length-1, errTooMuch, maxPacket>>10)
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(r, body); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF // the frame had begun
		}
		return packet{}, err
	}
	if proto == protoPacked {
		unpacked, err := unpack(body)
		if err != nil {
			return packet{}, err
		}
		body = unpacked
	}
	return packet{op: op, body: body}, nil
}

// unpack inflates the body of a packed frame, up to maxUnpacked bytes.
func unpack(packed []byte) ([]byte, error) {
	z, err := zlib.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, fmt.Errorf("%w: a packed packet does not unpack (%v)", errUnreadable, err)
	}
	defer z.Close()
	body, err := io.ReadAll(io.LimitReader(z, maxUnpacked+1))
	if err != nil {
		return nil, fmt.Errorf("%w: a packed packet does not unpack (%v)", errUnreadable, err)
	}
	if len(body) > maxUnpacked {
		return nil, fmt.Errorf("a packed packet that unpacks to %w (%d KiB)", errTooMuch, maxUnpacked>>10)
	}
	return body, nil
}

// budget lets at most left bytes be read through it: the bound on a whole session.
type budget struct {
	r    io.Reader
	left int
}

func (b *budget) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, fmt.Errorf("%w in one session (%d KiB)", errTooMuch, maxSession>>10)
	}
	if len(p) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= n
	return n, err
}

// reader walks through the body of a packet. A read past the end returns zeros and sets
// short: the caller checks once, after reading what it expected.
type reader struct {
	b     []byte
	short bool
}

func (r *reader) take(n int) []byte {
	if n < 0 || n > len(r.b) {
		r.short, r.b = true, nil
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u8() byte {
	if b := r.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if b := r.take(2); b != nil {
		return binary.LittleEndian.Uint16(b)
	}
	return 0
}

func (r *reader) u32() uint32 {
	if b := r.take(4); b != nil {
		return binary.LittleEndian.Uint32(b)
	}
	return 0
}

func (r *reader) u64() uint64 {
	if b := r.take(8); b != nil {
		return binary.LittleEndian.Uint64(b)
	}
	return 0
}

// The tag types (eMule Protocol Specification, section 6.1.3, and the short forms servers
// send to a client that claims "new tags").
const (
	tagHash     = 0x01 // 16 bytes
	tagString   = 0x02 // a length of two bytes, then text
	tagUint32   = 0x03
	tagFloat    = 0x04 // 4 bytes
	tagBool     = 0x05 // 1 byte
	tagBools    = 0x06 // a count of bits in two bytes, then count/8+1 bytes
	tagBlob     = 0x07 // a length of four bytes, then bytes
	tagUint16   = 0x08
	tagUint8    = 0x09
	tagBsob     = 0x0A // a length of one byte, then bytes
	tagUint64   = 0x0B
	tagString1  = 0x11 // text of 1 byte; the types count on from here
	tagString16 = 0x20 // text of 16 bytes
)

// tag is one tag of a file or server description: a name, and a number or a text. A tag of
// another kind (a hash, a float, a blob) is read past and carries neither.
type tag struct {
	id     byte   // the name, where it is one byte; 0 where the name is text
	isText bool   // the value is text
	isNum  bool   // the value is num
	text   []byte // as the server sent it: in no known character set
	num    uint64
}

// tag reads one tag. It reports false for a type it does not know: such a tag has no
// length to skip it by, so nothing behind it can be read.
func (r *reader) tag() (tag, bool) {
	var t tag
	kind := r.u8()
	if kind&0x80 != 0 { // "new tags": the name is one byte, without a length
		kind &^= 0x80
		t.id = r.u8()
	} else if n := int(r.u16()); n == 1 {
		t.id = r.u8()
	} else {
		r.take(n)
	}
	switch {
	case kind == tagString:
		t.isText, t.text = true, r.take(int(r.u16()))
	case kind >= tagString1 && kind <= tagString16:
		t.isText, t.text = true, r.take(int(kind-tagString1)+1)
	case kind == tagUint8:
		t.isNum, t.num = true, uint64(r.u8())
	case kind == tagUint16:
		t.isNum, t.num = true, uint64(r.u16())
	case kind == tagUint32:
		t.isNum, t.num = true, uint64(r.u32())
	case kind == tagUint64:
		t.isNum, t.num = true, r.u64()
	case kind == tagHash:
		r.take(16)
	case kind == tagFloat:
		r.take(4)
	case kind == tagBool:
		r.take(1)
	case kind == tagBools:
		r.take(int(r.u16())/8 + 1)
	case kind == tagBlob:
		n := r.u32()
		if uint64(n) > uint64(len(r.b)) {
			r.short = true
			return tag{}, false
		}
		r.take(int(n))
	case kind == tagBsob:
		r.take(int(r.u8()))
	default:
		return tag{}, false
	}
	return t, !r.short
}

// Tags a client sends, as a server of any age reads them: the type, the length of the name
// (always 1 here), the name, the value.

func textTag(id byte, value string) []byte {
	out := []byte{tagString, 1, 0, id, 0, 0}
	binary.LittleEndian.PutUint16(out[4:], uint16(len(value)))
	return append(out, value...)
}

func numberTag(id byte, value uint32) []byte {
	out := []byte{tagUint32, 1, 0, id, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(out[4:], value)
	return out
}
