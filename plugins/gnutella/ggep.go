package gnutella

// GGEP, the Gnutella Generic Extension Protocol: the block of named extensions that pings,
// pongs, hits and the values of the DHT carry (the GGEP specification).
//
// A block is the byte 0xC3 and then extensions. Each is a byte of flags (bit 7: the last
// one; bit 6: the data is COBS encoded, so that it holds no zero byte; bit 5: the data is
// deflated; bits 0 to 3: the length of the id), the id, the length of the data in one to
// three bytes of six bits each (bit 7: more follow; bit 6: the last), and the data.

import (
	"bytes"
	"compress/zlib"
	"io"
)

const (
	ggepMagic = 0xC3
	// maxExtensions bounds how many extensions of one block are read: 32, as gtk-gnutella
	// reads at most.
	maxExtensions = 32
	// maxInflated bounds what one deflated extension may grow to: 64 KiB, which is more
	// than a message holds.
	maxInflated = 64 << 10
)

// extension is one named value of a GGEP block, decoded.
type extension struct {
	id   string
	data []byte
}

// readGGEP reads the block that begins at b[0], which is the magic byte, and returns its
// extensions and how many bytes it took. A block that is cut short, or whose lengths lie,
// returns what was whole before the fault, the bytes up to it, and false.
func readGGEP(b []byte) (found []extension, taken int, whole bool) {
	if len(b) == 0 || b[0] != ggepMagic {
		return nil, 0, false
	}
	at := 1
	for len(found) < maxExtensions {
		if at >= len(b) {
			return found, at, false
		}
		flags := b[at]
		idLength := int(flags & 0x0F)
		if idLength == 0 || flags&0x10 != 0 || at+1+idLength > len(b) {
			return found, at, false
		}
		id := string(b[at+1 : at+1+idLength])
		at += 1 + idLength
		length, lengthBytes := 0, 0
		for {
			if at >= len(b) || lengthBytes == 3 {
				return found, at, false
			}
			c := b[at]
			at++
			lengthBytes++
			length = length<<6 | int(c&0x3F)
			if c&0x40 != 0 {
				break
			}
			if c&0x80 == 0 {
				return found, at, false // neither "more" nor "last": no length
			}
		}
		if length > len(b)-at {
			return found, at, false
		}
		data := b[at : at+length]
		at += length
		ok := true
		if flags&0x40 != 0 {
			data, ok = cobsDecode(data)
		}
		if ok && flags&0x20 != 0 {
			data, ok = inflate(data)
		}
		if ok {
			found = append(found, extension{id: id, data: data})
		}
		if flags&0x80 != 0 {
			return found, at, true
		}
	}
	return found, at, false
}

// writeGGEP writes a block of extensions as they are: not encoded, not deflated. It is for
// what strata sends, whose values are a few bytes.
func writeGGEP(extensions ...extension) []byte {
	block := []byte{ggepMagic}
	for i, e := range extensions {
		flags := byte(len(e.id))
		if i == len(extensions)-1 {
			flags |= 0x80
		}
		block = append(block, flags)
		block = append(block, e.id...)
		block = append(block, 0x40|byte(len(e.data))) // every value strata sends is below 64 bytes
		block = append(block, e.data...)
	}
	return block
}

// cobsDecode undoes consistent overhead byte stuffing: each run begins with a byte that
// says where the next zero byte stood.
func cobsDecode(b []byte) ([]byte, bool) {
	out := make([]byte, 0, len(b))
	for len(b) > 0 {
		code := int(b[0])
		if code == 0 || code > len(b) {
			return nil, false
		}
		out = append(out, b[1:code]...)
		b = b[code:]
		if code < 0xFF && len(b) > 0 {
			out = append(out, 0)
		}
	}
	return out, true
}

// inflate undoes the deflating of one extension, bounded.
func inflate(b []byte) ([]byte, bool) {
	r, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, false
	}
	out, err := io.ReadAll(io.LimitReader(r, maxInflated+1))
	if err != nil || len(out) > maxInflated {
		return nil, false
	}
	return out, true
}

// size reads a file size as GGEP writes it ("LF", and "length" and "avail" in the DHT):
// little-endian with the leading zero bytes left out, one to eight bytes, never zero.
func ggepSize(b []byte) (int64, bool) {
	if len(b) < 1 || len(b) > 8 {
		return 0, false
	}
	var v uint64
	for i := len(b) - 1; i >= 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	if v == 0 || v > 1<<62 {
		return 0, false
	}
	return int64(v), true
}
