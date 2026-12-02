package ed2k

import (
	"encoding/hex"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The tags of a file in a search answer that this plugin reads. Every other tag is read past: type, format, media details, and
// the AICH root, which a sighting could only pass on as asserted beside an addressed name.
const (
	fileName    = 0x01 // text
	fileSize    = 0x02 // a number: the size, or its low 32 bits
	fileSizeHi  = 0x3A // a number: the high 32 bits of the size of a file of 4 GiB or more
	fileSources = 0x15 // a number: how many of the server's users offer the file
)

// The tags of a server's description of itself.
const (
	serverName        = 0x01
	serverDescription = 0x0B
)

// entry is one file of a search answer, as the server describes it.
type entry struct {
	hash string // the eD2k hash, lower-case hex
	name string // fit to show; empty when the server gave none
	size int64  // 0 when the server gave none
	// sources is how many users the server says offer the file; counted says the server
	// gave that number at all. A server can list a file it remembers with 0 sources.
	sources int
	counted bool
}

// parseResults reads the body of a search answer (section 6.2.10): a count, then for every
// file its hash, the id and port of one user who offers it, and a list of tags. A byte
// behind the last file says whether the server has more than it sent (0x00 or 0x01; the
// specification does not know it).
//
// The id and port are passed over unread: whose they are is nothing strata keeps.
func parseResults(body []byte) (entries []entry, more bool, err error) {
	r := reader{b: body}
	count := int(r.u32())
	// A file takes at least hash, id, port and the count of its tags: no length field can
	// ask for more entries than the body has room for.
	const least = 16 + 4 + 2 + 4
	if r.short || count > len(r.b)/least {
		return nil, false, errUnreadable
	}
	for range count {
		e := entry{hash: hex.EncodeToString(r.take(16))}
		r.take(4 + 2) // one holder's id and port
		tags := int(r.u32())
		if r.short || tags > len(r.b)/3 { // the shortest tag is three bytes
			return nil, false, errUnreadable
		}
		var low, high uint64
		for range tags {
			t, ok := r.tag()
			if !ok {
				return nil, false, errUnreadable
			}
			switch {
			case t.id == fileName && t.isText:
				e.name = text(t.text, maxTitle)
			case t.id == fileSize && t.isNum:
				low = t.num
			case t.id == fileSizeHi && t.isNum:
				high = t.num
			case t.id == fileSources && t.isNum:
				e.sources, e.counted = int(min(t.num, math.MaxInt32)), true
			}
		}
		if high > math.MaxInt32 || low > math.MaxInt64-high<<32 {
			return nil, false, errUnreadable // no file is that long
		}
		e.size = int64(high<<32 + low)
		entries = append(entries, e)
	}
	if r.short {
		return nil, false, errUnreadable
	}
	return entries, len(r.b) > 0 && r.b[0] == 1, nil
}

// parseMessage reads a message for people (section 6.2.2): a length, then lines separated
// by CR, LF or both. It returns the lines, each fit to show, without the empty ones.
func parseMessage(body []byte) []string {
	r := reader{b: body}
	n := int(r.u16())
	raw := r.take(min(n, len(r.b)))
	var lines []string
	for line := range strings.FieldsFuncSeq(string(raw), func(c rune) bool { return c == '\r' || c == '\n' }) {
		if line = text([]byte(line), maxLine); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// parseIdent reads a server's description of itself (section 6.2.8): a hash, its address
// and port, and tags, of which the name and the description are for people.
func parseIdent(body []byte) (name, description string, ok bool) {
	r := reader{b: body}
	r.take(16 + 4 + 2)
	tags := int(r.u32())
	if r.short || tags > len(r.b)/3 {
		return "", "", false
	}
	for range tags {
		t, ok := r.tag()
		if !ok {
			break // what was read so far stands
		}
		switch {
		case t.id == serverName && t.isText:
			name = text(t.text, maxName)
		case t.id == serverDescription && t.isText:
			description = text(t.text, maxLine)
		}
	}
	return name, description, true
}

// How much of a server's text is shown, in characters.
const (
	maxTitle = 240 // a file's name: eD2k clients cut names at 255 bytes
	maxLine  = 160 // one line of a message, or a description
	maxName  = 80  // a server's name
)

// text makes bytes a server sent fit to show: UTF-8, in one line, printable, at most most
// characters. A name arrives in whatever the client that offered it used. Servers ask
// clients for UTF-8 and most names are; bytes that are not are read as ISO 8859-1, which
// keeps every byte visible where the true character set is unknown. Characters that do not
// print, among them those that turn the direction of text, become blanks; runs of blanks
// become one.
func text(raw []byte, most int) string {
	s := string(raw)
	if !utf8.Valid(raw) {
		latin1 := make([]rune, len(raw))
		for i, b := range raw {
			latin1[i] = rune(b)
		}
		s = string(latin1)
	}
	words := strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) })
	shown := []rune(strings.Join(words, " "))
	if len(shown) > most {
		shown = append(shown[:most], '…')
	}
	return string(shown)
}

// maxWords is the most bytes of search words sent to a server.
const maxWords = 255

// oneLine makes words a user typed fit to send: UTF-8, which is what servers match on from
// a client that claims Unicode, in one line, without control characters, at most maxWords
// bytes. The frame gives the text its length, so nothing in it can begin a message of its
// own; the cleaning is for the server's word splitter.
func oneLine(words string) string {
	words = strings.Join(strings.FieldsFunc(strings.ToValidUTF8(words, " "), func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " ")
	for len(words) > maxWords {
		_, last := utf8.DecodeLastRuneInString(words)
		words = strings.TrimRight(words[:len(words)-last], " ")
	}
	return words
}
