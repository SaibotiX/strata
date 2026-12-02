package gopher

import (
	"bytes"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// item is one line of a Gopher menu (RFC 1436, section 2): a type character, a display
// string for people, and where the thing is. The zero item stands for a line that could
// not be read.
type item struct {
	kind     byte   // the type character
	display  string // UTF-8, in one line
	selector string // the octets its holder must be sent, exactly as the menu gave them
	host     string // lower case
	port     int
}

// The item types that mean something to this plugin (RFC 1436, section 3.8). Every other
// type is a thing a server holds: a file, a menu, a picture.
const (
	kindError  = '3'
	kindSearch = '7'
	kindInfo   = 'i' // a line of text that leads nowhere; not in the RFC, used everywhere
)

// parseItem reads one menu line, without its line ending: the type and the display
// string, then selector, host and port, each after a tab. Further fields, which Gopher+
// servers add, are ignored as the RFC asks.
func parseItem(line []byte) (it item, ok bool) {
	fields := bytes.SplitN(line, []byte{'\t'}, 5)
	if len(fields) < 4 || len(fields[0]) == 0 {
		return item{}, false
	}
	it = item{kind: fields[0][0], display: text(fields[0][1:]), selector: string(fields[1])}
	if it.kind == kindInfo || it.kind == kindError {
		return it, true // leads nowhere: servers fill host and port with placeholders
	}
	if it.host, ok = hostName(string(fields[2])); !ok {
		return item{}, false
	}
	if it.port, ok = portNumber(string(fields[3])); !ok {
		return item{}, false
	}
	return it, true
}

// locator returns the address of an item as RFC 4266 writes it:
// gopher://host:port/<type><selector>. It is canonical: the host in lower case, the port
// always there, and the selector octet for octet, percent-encoded wherever a URI path
// cannot carry an octet as it is. So it is plain ASCII whatever the server sent.
func (it item) locator() string {
	address := url.URL{
		Scheme: "gopher",
		Host:   it.host + ":" + strconv.Itoa(it.port),
		Path:   "/" + string([]byte{it.kind}) + it.selector,
	}
	return address.String()
}

// text returns what a server wrote for people as UTF-8 in one line. Gopher declares no
// character set: servers of today mostly send UTF-8, and RFC 1436 names ISO 8859-1 for
// eight-bit text, so bytes that are not UTF-8 are read as that. Runs of blanks, with which
// menus draw columns, become one space.
func text(raw []byte) string {
	s := string(raw)
	if !utf8.Valid(raw) {
		latin1 := make([]rune, len(raw))
		for i, b := range raw {
			latin1[i] = rune(b)
		}
		s = string(latin1)
	}
	return strings.Join(strings.Fields(s), " ")
}

// hostName returns s in lower case if it can be the host of a locator or a connection: a
// DNS name or an IPv4 address.
func hostName(s string) (string, bool) {
	if s == "" || len(s) > 253 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '.', c == '-', c == '_':
		default:
			return "", false
		}
	}
	return strings.ToLower(s), true
}

// portNumber reads a TCP port: digits only, 1 to 65535.
func portNumber(s string) (int, bool) {
	n, err := strconv.ParseUint(s, 10, 16)
	return int(n), err == nil && n > 0
}
