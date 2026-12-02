package gnutella

// What a hit states. A hit message is one program's answer to a query: a head, a result
// for each file, a trailer, and as its last 16 bytes the id of the program that answered
// (Gnutella 0.6 draft, 2.2.6).
//
// A result is the file's index at that program, its size in 32 bits, its name up to a zero
// byte, and extensions up to another: text, "urn:sha1:" or "urn:bitprint:" as HUGE writes
// them (the HUGE 0.94 draft), separated by 0x1C, and a GGEP block. Read from the GGEP
// block: "H" (a SHA-1 in bytes, or a SHA-1 and a Tiger tree root), "TT" (a Tiger tree
// root), "LF" (the size, for a file of 4 GiB or more, whose 32 bits cannot hold it) and
// "PR0" to "PR4" and "PRU", which say that the program has only a part of the file.
// Everything else is read past, "ALT" among it:
// hosts the program only knows of are nobody who answered.

import (
	"bytes"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
)

const (
	hitHead = 11 // number of results, port, address, speed
	idSize  = 16
	// maxName is the most characters of a file's name that are kept.
	maxName = 255
)

// result is one file of a hit message.
type result struct {
	name    string
	size    int64
	sha1    string // 40 hex, or empty where the hit states none
	tth     string // 48 hex, or empty
	partial bool
}

// hit is one hit message: the files of one program.
type hit struct {
	results []result
	program [idSize]byte
	// letters are the four letters behind the results by which a program says what kind
	// it is, such as "GTKG": a kind of program and nothing of its holder. Empty
	// where a hit has none that can be shown.
	letters string
}

var errHit = errors.New("a hit that cannot be read")

// readHit reads the payload of a hit message. Every length is held against what is
// there: a count of results the payload cannot hold, a name without its end and a
// program without an id are no hit.
func readHit(payload []byte) (hit, error) {
	var h hit
	if len(payload) < hitHead+idSize {
		return h, errHit
	}
	copy(h.program[:], payload[len(payload)-idSize:])
	if h.program == [idSize]byte{} {
		return h, errHit // a blank id is dropped
	}
	results := int(payload[0])
	rest := payload[hitHead : len(payload)-idSize]
	for i := 0; i < results; i++ {
		if len(rest) < 8 {
			return h, errHit
		}
		r := result{size: int64(binary.LittleEndian.Uint32(rest[4:8]))}
		rest = rest[8:]
		end := bytes.IndexByte(rest, 0)
		if end < 0 {
			return h, errHit
		}
		r.name = clean(string(rest[:end]), maxName)
		rest = rest[end+1:]
		var ok bool
		if rest, ok = r.extensions(rest); !ok {
			return h, errHit
		}
		h.results = append(h.results, r)
	}
	if len(rest) >= 4 {
		h.letters = lettersOf(rest[:4])
	}
	return h, nil
}

// lettersOf reads a vendor code: four letters or digits, and nothing else.
func lettersOf(code []byte) string {
	for _, b := range code {
		if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9') {
			return ""
		}
	}
	return strings.ToUpper(string(code))
}

// extensions reads the extensions of one result up to the zero byte that ends them, and
// returns what follows it. A GGEP block is read by its own lengths, so that a zero byte
// inside one, which a careless program leaves there, does not end the result early.
func (r *result) extensions(b []byte) ([]byte, bool) {
	var first string
	for {
		if len(b) == 0 {
			return nil, false
		}
		switch b[0] {
		case 0:
			return b[1:], true
		case 0x1C:
			b = b[1:]
		case ggepMagic:
			found, taken, whole := readGGEP(b)
			r.ggep(found, &first)
			if !whole {
				// What follows a block that broke off cannot be told from its inside: the
				// result ends at the next zero byte, as it would have without the block.
				end := bytes.IndexByte(b[taken:], 0)
				if end < 0 {
					return nil, false
				}
				return b[taken+end+1:], true
			}
			b = b[taken:]
		default:
			end := bytes.IndexAny(b, "\x00\x1c")
			if end < 0 {
				return nil, false
			}
			r.urn(string(b[:end]), &first)
			b = b[end:]
		}
	}
}

// state notes a SHA-1 a result states. A result that states two different ones states
// none: nobody can say which is meant.
func (r *result) state(sha1 string, first *string) {
	switch {
	case *first == "":
		*first, r.sha1 = sha1, sha1
	case *first != sha1:
		r.sha1 = ""
	}
}

// urn reads one extension written as text. A digest is as many characters as it must be,
// and what stands behind it is read past.
func (r *result) urn(text string, first *string) {
	lower := strings.ToLower(text)
	switch {
	case strings.HasPrefix(lower, "urn:sha1:"):
		if sha1, _, ok := fromBase32(text[len("urn:sha1:"):], 20); ok {
			r.state(sha1, first)
		}
	case strings.HasPrefix(lower, "urn:bitprint:"):
		sha1, rest, ok := fromBase32(text[len("urn:bitprint:"):], 20)
		if !ok {
			return
		}
		r.state(sha1, first)
		if tth, _, ok := fromBase32(strings.TrimPrefix(rest, "."), 24); ok && strings.HasPrefix(rest, ".") {
			r.tth = tth
		}
	case strings.HasPrefix(lower, "urn:ttroot:"):
		if tth, _, ok := fromBase32(text[len("urn:ttroot:"):], 24); ok {
			r.tth = tth
		}
	}
}

// ggep reads the extensions of a GGEP block that say something of the file.
func (r *result) ggep(found []extension, first *string) {
	for _, e := range found {
		switch e.id {
		case "H":
			// One byte for the kind, then the digest: 1 is a SHA-1, 2 a SHA-1 and a Tiger
			// tree root behind it.
			switch {
			case len(e.data) == 21 && e.data[0] == 1:
				r.state(hex.EncodeToString(e.data[1:21]), first)
			case len(e.data) == 45 && e.data[0] == 2:
				r.state(hex.EncodeToString(e.data[1:21]), first)
				r.tth = hex.EncodeToString(e.data[21:45])
			}
		case "TT":
			if len(e.data) == 24 {
				r.tth = hex.EncodeToString(e.data)
			}
		case "LF":
			if size, ok := ggepSize(e.data); ok {
				r.size = size
			}
		case "PR0", "PR1", "PR2", "PR3", "PR4", "PRU":
			r.partial = true
		}
	}
}

// fromBase32 reads a digest of size bytes from the start of a text, as Gnutella writes it:
// RFC 4648 base32 without padding, in either case. It returns the digest in lower-case hex
// and what follows it.
func fromBase32(text string, size int) (digest, rest string, ok bool) {
	encoding := base32.StdEncoding.WithPadding(base32.NoPadding)
	length := encoding.EncodedLen(size)
	if len(text) < length {
		return "", "", false
	}
	raw, err := encoding.DecodeString(strings.ToUpper(text[:length]))
	if err != nil || len(raw) != size {
		return "", "", false
	}
	return hex.EncodeToString(raw), text[length:], true
}
