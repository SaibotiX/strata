package usenet

// yEnc, the encoding nearly every binary on Usenet travels in (yEnc draft 1.3). An article carries one part of a file between two keyword lines:
//
//	=ybegin part=2 total=3 line=128 size=<size of the file> name=<its name>
//	=ypart begin=<first byte, counted from 1> end=<last byte>
//	... every byte plus 42, with "=" before a byte that would break a line ...
//	=yend size=<size of this part> part=2 pcrc32=<CRC-32 of this part> [crc32=<of the file>]
//
// strata reads one article of a post for what these lines assert: the name, the exact size
// and, where the trailer has it, the CRC-32 of the whole file. The bytes are decoded only
// to see that the article arrived intact; nothing of them is kept or reported.

import (
	"bytes"
	"errors"
	"hash/crc32"
	"strconv"
	"strings"
)

// yencPart is one decoded article.
type yencPart struct {
	name       string // of the file
	size       int64  // of the file, from =ybegin
	part       int    // 0 when the header numbers no parts
	total      int    // how many parts the header says there are; 0 when it does not say
	begin, end int64  // the bytes of the file this part holds, counted from 1; 0 without =ypart
	data       []byte // the decoded bytes of this part
	partSize   int64  // from =yend
	pcrc, crc  string // the trailer's pcrc32 and crc32 as eight hex digits; "" when absent
}

var (
	errNotYenc   = errors.New("the article holds nothing in yEnc")
	errYencBroke = errors.New("the article's yEnc data is damaged")
)

// decodeYenc reads the yEnc part out of an article body whose lines end in line feeds.
func decodeYenc(body []byte) (yencPart, error) {
	var y yencPart
	lines := bytes.Split(body, []byte{'\n'})
	at := 0
	// Text may come before the header; a "=ybegin" without size and name is talk about
	// yEnc, not a file ("Headers and Trailers").
	for ; at < len(lines); at++ {
		if !bytes.HasPrefix(lines[at], []byte("=ybegin ")) {
			continue
		}
		head := string(lines[at])
		words, name, named := strings.Cut(head, " name=")
		keys := keywords(words)
		size, sized := number(keys["size"])
		if !named || !sized {
			continue
		}
		y.name, y.size = tidy(decodeText([]byte(name))), size
		if part, numbered := number(keys["part"]); numbered {
			y.part = int(min(part, 1<<30))
		}
		if total, counted := number(keys["total"]); counted {
			y.total = int(min(total, 1<<30))
		}
		break
	}
	if at == len(lines) {
		return y, errNotYenc
	}
	at++
	if at < len(lines) && bytes.HasPrefix(lines[at], []byte("=ypart ")) {
		keys := keywords(string(lines[at]))
		begin, hasBegin := number(keys["begin"])
		end, hasEnd := number(keys["end"])
		if !hasBegin || !hasEnd || begin < 1 || end < begin {
			return y, errYencBroke
		}
		y.begin, y.end = begin, end
		at++
	}
	for ; at < len(lines); at++ {
		line := lines[at]
		if bytes.HasPrefix(line, []byte("=yend")) {
			keys := keywords(string(line))
			partSize, sized := number(keys["size"])
			if !sized {
				return y, errYencBroke
			}
			y.partSize, y.pcrc, y.crc = partSize, checksum(keys["pcrc32"]), checksum(keys["crc32"])
			return y, nil
		}
		for i := 0; i < len(line); i++ {
			c := line[i]
			switch {
			case c == '\r' || c == '\n':
				continue // never data: an encoder escapes them ("Encoding Principle")
			case c == '=' && i+1 < len(line):
				i++
				c = line[i] - 64
			}
			y.data = append(y.data, c-42)
		}
	}
	return y, errYencBroke // no trailer: the article was cut off
}

// keywords reads the "key=value" words of a keyword line.
func keywords(line string) map[string]string {
	keys := map[string]string{}
	for _, word := range strings.Fields(line) {
		if key, value, isPair := strings.Cut(word, "="); isPair && key != "" {
			keys[key] = value
		}
	}
	return keys
}

func number(text string) (int64, bool) {
	n, err := strconv.ParseInt(text, 10, 64)
	return n, err == nil && n >= 0
}

// checksum normalises a CRC-32 as encoders write it: up to eight hex digits, any case.
func checksum(text string) string {
	n, err := strconv.ParseUint(text, 16, 32)
	if err != nil {
		return ""
	}
	return strconv.FormatUint(1<<32|n, 16)[1:]
}

// intact says the article arrived as it was posted, as far as its own figures can tell:
// the data has the length the trailer states; that is the file's length, or the length of
// a byte range inside the file; and the data has the CRC-32 the trailer gives for it
// ("Headers and Trailers", "Multi-part Encoded Binaries").
func (y yencPart) intact() bool {
	switch {
	case int64(len(y.data)) != y.partSize:
		return false
	case y.begin == 0 && y.partSize != y.size:
		return false
	case y.begin > 0 && (y.end > y.size || y.end-y.begin+1 != y.partSize):
		return false
	}
	sum := checksum(strconv.FormatUint(uint64(crc32.ChecksumIEEE(y.data)), 16))
	if y.whole() {
		// Encoders write the CRC-32 of a file in one piece as crc32, a few as pcrc32.
		return (y.crc == "" || y.crc == sum) && (y.pcrc == "" || y.pcrc == sum)
	}
	return y.pcrc == "" || y.pcrc == sum
}

// whole says this one part is the entire file.
func (y yencPart) whole() bool {
	return y.partSize == y.size && (y.begin == 0 || (y.begin == 1 && y.end == y.size))
}

// fileCRC returns the CRC-32 the article asserts for the whole file, if it asserts one that
// can be told from a checksum of the part. Call it only for an intact part.
func (y yencPart) fileCRC() string {
	if y.whole() {
		if y.crc != "" {
			return y.crc
		}
		return y.pcrc
	}
	// On one part of several, crc32 is the file's checksum only beside a pcrc32 that
	// proved to be the part's: some encoders write the part's checksum under either name.
	if y.crc != "" && y.pcrc != "" && y.crc != y.pcrc {
		return y.crc
	}
	return ""
}
