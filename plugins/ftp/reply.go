package ftp

// What a server sends: replies, as RFC 959 section 4.2 defines them, read as far as strata
// needs them and no further than its limits.
//
// A reply is three digits and a text. With a hyphen behind the digits it goes on over
// further lines, until one that starts with the same digits and a space. What stands on
// the lines between is the server's business: features (RFC 2389), the facts of a file
// (RFC 3659), or a page of house rules.

import (
	"bytes"
	"strconv"
	"strings"
	"time"
)

const (
	// lineLimit is the longest line read. RFC 959 names no limit; a line of facts carries
	// a path, which strata itself keeps under maxPath.
	lineLimit = 4 << 10
	// replyLimit is the most read of one reply: a greeting may be a page of rules of a
	// few KiB.
	replyLimit = 64 << 10
)

// reply is one reply of a server.
type reply struct {
	code int
	// lines holds the text of every line as it was sent, bytes and all: the first and the
	// last without their digits, those between whole.
	lines []string
}

// text is what the reply says, fit to show to who asked as t: its last line, where a
// server puts the outcome when it has sent a notice first.
func (r reply) text(t target) string {
	said := strconv.Itoa(r.code)
	if words := t.fit(r.lines[len(r.lines)-1], 160); words != "" {
		said += " " + words
	}
	if len(r.lines) > 1 {
		said += " (" + strconv.Itoa(len(r.lines)) + " lines)"
	}
	return said
}

// inner returns the lines between the first and the last, each without what marks it as a
// line between: one space (RFC 2389 section 3.2, RFC 3659 section 7.2), or the digits and
// a hyphen once more, which some servers send when set up to.
func (r reply) inner() []string {
	if len(r.lines) < 3 {
		return nil
	}
	again := strconv.Itoa(r.code) + "-"
	lines := make([]string, 0, len(r.lines)-2)
	for _, line := range r.lines[1 : len(r.lines)-1] {
		if rest, marked := strings.CutPrefix(line, again); marked {
			line = rest
		} else {
			line = strings.TrimPrefix(line, " ")
		}
		lines = append(lines, line)
	}
	return lines
}

// status reads the start of a line: three digits and what separates them from the text,
// a space or a hyphen. A line of digits alone counts as one with a space.
func status(line []byte) (code int, more bool, text string, ok bool) {
	if len(line) < 3 || line[0] < '1' || line[0] > '5' || !digit(line[1]) || !digit(line[2]) {
		return 0, false, "", false
	}
	code = int(line[0]-'0')*100 + int(line[1]-'0')*10 + int(line[2]-'0')
	switch {
	case len(line) == 3:
		return code, false, "", true
	case line[3] == ' ':
		return code, false, string(line[4:]), true
	case line[3] == '-':
		return code, true, string(line[4:]), true
	}
	return 0, false, "", false
}

func digit(c byte) bool { return '0' <= c && c <= '9' }

// Telnet's command bytes (RFC 854). The control connection follows Telnet (RFC 959
// section 2.3), so a server may send them between the text.
const (
	iac  = 255
	will = 251
	dont = 254
)

// untelnet takes the Telnet commands out of a line: strata negotiates nothing, and their
// bytes are no part of what the server says.
func untelnet(line []byte) []byte {
	if bytes.IndexByte(line, iac) < 0 {
		return line
	}
	text := line[:0]
	for i := 0; i < len(line); i++ {
		switch {
		case line[i] != iac:
			text = append(text, line[i])
		case i+1 < len(line) && line[i+1] == iac: // a doubled FF is the byte itself
			text = append(text, iac)
			i++
		case i+1 < len(line) && line[i+1] >= will && line[i+1] <= dont: // an option follows
			i += 2
		default:
			i++
		}
	}
	return text
}

// number reads a size: digits and nothing else.
func number(text string) (int64, bool) {
	text = strings.TrimSpace(text)
	if text == "" || len(text) > 18 {
		return 0, false
	}
	for i := 0; i < len(text); i++ {
		if !digit(text[i]) {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(text, 10, 64)
	return n, err == nil
}

// moment reads a time as FTP writes it (RFC 3659 section 2.3): YYYYMMDDHHMMSS in UTC,
// with a fraction of a second behind a dot if the server has one. It returns the zero time
// for anything else, also for a date no file on an FTP server can have: before FTP
// existed, where servers put a clock that was never set, or after now.
func moment(text string, now time.Time) time.Time {
	text = strings.TrimSpace(text)
	whole, fraction, _ := strings.Cut(text, ".")
	if len(whole) != 14 || len(fraction) > 9 {
		return time.Time{}
	}
	for i := 0; i < len(whole)+len(fraction); i++ {
		if c := (whole + fraction)[i]; !digit(c) {
			return time.Time{}
		}
	}
	t, err := time.Parse("20060102150405", whole)
	if err != nil || t.Before(born) || t.After(now) {
		return time.Time{}
	}
	return t.UTC()
}

// quoted reads the directory out of a 257 reply (RFC 959 appendix II): it stands between
// double quotes, and a quote in its name is doubled.
func quoted(text string) (string, bool) {
	start := strings.IndexByte(text, '"')
	if start < 0 {
		return "", false
	}
	var dir strings.Builder
	for i := start + 1; i < len(text); i++ {
		switch {
		case text[i] != '"':
			dir.WriteByte(text[i])
		case i+1 < len(text) && text[i+1] == '"':
			dir.WriteByte('"')
			i++
		default:
			return dir.String(), true
		}
	}
	return "", false
}

// facts reads the facts of the entry in a reply to MLST (RFC 3659 section 7.2): the names
// in lower case. Of several entries, which a server sends for a thing of several types,
// the one that says "file" counts. The name behind the facts is not read: servers repeat
// what was asked, shorten it to its last part or lengthen it to a whole path.
func facts(r reply) (map[string]string, bool) {
	var first map[string]string
	for _, line := range r.inner() {
		// Facts, a space, the name. A line that is only facts lost an empty name on the way.
		list, _, named := strings.Cut(line, " ")
		if !named && !strings.HasSuffix(list, ";") {
			continue
		}
		entry := map[string]string{}
		for _, fact := range strings.Split(list, ";") {
			if name, value, ok := strings.Cut(fact, "="); ok {
				entry[strings.ToLower(name)] = value
			}
		}
		if strings.EqualFold(entry["type"], "file") {
			return entry, true
		}
		if first == nil {
			first = entry
		}
	}
	return first, first != nil
}
