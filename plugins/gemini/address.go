package gemini

// Addresses: a capsule row, a link and a search result into who is asked (target) and
// for what (address), and an address into the one spelling a copy is known by.
//
// Everything that is sent comes through here. A request is one line, so nothing that
// could end the line passes: an address is written anew from its parts, every byte that a
// URI does not carry as it is percent-encoded.

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// defaultPort is Gemini's own port (protocol specification 0.24.1, "Overview").
	defaultPort = 1965
	// maxRequest is the longest address a request may hold: "the URI MUST NOT exceed 1024
	// bytes" (protocol specification, "Requests").
	maxRequest = 1024
	// maxLink is the longest text read as a link at all. Beyond it nothing is parsed.
	maxLink = 4096
	// searchPath is where a search capsule takes its words, as the query of this path.
	// TLGS and Kennedy both answer there.
	searchPath = "/search"
)

// target is who is asked: one server, by host and port.
type target struct {
	host string // in lower case and ASCII; an IPv6 address without its brackets
	port int
}

// addr is the address to dial, and the name a server's certificate and its wish for quiet
// are kept under: host and port in lower case.
func (t target) addr() string { return bracketed(t.host) + ":" + strconv.Itoa(t.port) }

// name is what people call the server, and the holder of a copy: the host, and the port
// where it is not Gemini's own.
func (t target) name() string {
	if t.port == defaultPort {
		return bracketed(t.host)
	}
	return t.addr()
}

func bracketed(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

// address is one gemini: address, read and written anew.
type address struct {
	t     target
	path  string // percent-encoded, in one spelling, beginning with a slash
	query string // percent-encoded, in one spelling, without the question mark
	asks  bool   // the address has a query, which may be empty
}

// String is the address in its one spelling, which is what is sent and what a copy that a
// capsule listed is known by:
//
//	gemini://host[:port]/path[?query]
//
// The host in lower case, the port only where it is not 1965, an empty path as "/", no
// fragment. In path and query a percent-encoded letter, digit, "-", ".", "_" or "~" stands
// for itself, every other percent-encoding is written with upper-case digits, and every
// byte a URI cannot carry is percent-encoded. Nothing else is touched: "." and ".." in a
// path stay, since only its server knows what they mean there.
func (a address) String() string {
	s := "gemini://" + a.t.name() + a.path
	if a.asks {
		s += "?" + a.query
	}
	return s
}

// shown is the address for a trace or a failure. An address that came from elsewhere (a
// link, a redirect, an index) may carry a key in its query, so the query is left out and a
// mark stands in its place.
func (a address) shown() string {
	s := "gemini://" + a.t.name() + a.path
	if a.asks {
		s += "?…"
	}
	return clean(s, 200)
}

// file is the last name of the address's path, decoded: what a copy there is called.
func (a address) file() string {
	last := a.path[strings.LastIndex(a.path, "/")+1:]
	name, err := url.PathUnescape(last)
	if err != nil {
		return last
	}
	return name
}

// readAddress reads a gemini: address. Its errors complete "the link … " and "the
// address … ", and never repeat the text.
func readAddress(text string) (address, error) {
	if len(text) > maxLink {
		return address{}, errors.New("is too long to be an address")
	}
	u, err := url.Parse(strings.TrimSpace(text))
	switch {
	case err != nil:
		return address{}, errors.New("cannot be read as an address")
	case !strings.EqualFold(u.Scheme, "gemini"):
		return address{}, errors.New("is no gemini:// address")
	case u.Opaque != "" || u.Host == "":
		return address{}, errors.New("names no server: a Gemini address is written like gemini://capsule.example/file.txt")
	case u.User != nil:
		return address{}, errors.New("has a login in it, which no Gemini address may have and every server must refuse")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if !isHostName(host) {
		return address{}, errors.New("has no host name strata can ask; a name in other letters than ASCII is written in its xn-- form")
	}
	a := address{t: target{host: host, port: defaultPort}}
	if text := u.Port(); text != "" {
		port, err := strconv.ParseUint(text, 10, 16)
		if err != nil || port == 0 {
			return address{}, errors.New("names a port that is no number from 1 to 65535")
		}
		a.t.port = int(port)
	}
	a.path = respell(u.EscapedPath(), "/")
	if a.path == "" {
		a.path = "/" // "a empty path component and a path component of "/" are equivalent"
	}
	if u.RawQuery != "" || u.ForceQuery {
		a.asks, a.query = true, respell(u.RawQuery, "/?")
	}
	if len(a.String()) > maxRequest {
		return address{}, fmt.Errorf("is longer than the %d bytes a Gemini request may have", maxRequest)
	}
	return a, nil
}

// readCapsule reads a row: the name of a search capsule, typed like search.example.org,
// also with gemini:// before it, a port behind it, and the path of its search.
func readCapsule(row sdk.Source) (target, error) {
	typed := strings.TrimSpace(row.Values[addressField])
	if typed == "" {
		return target{}, errors.New("the capsule has no address")
	}
	if !strings.Contains(typed, "://") {
		typed = "gemini://" + typed
	}
	a, err := readAddress(typed)
	if err != nil {
		return target{}, fmt.Errorf("the capsule's address %v; type its name, like search.example.org", err)
	}
	if a.asks || (a.path != "/" && strings.TrimSuffix(a.path, "/") != searchPath) {
		return target{}, fmt.Errorf("the capsule's address names more than a server: type only its name, like %s; its search is asked at %s",
			a.t.name(), searchPath)
	}
	return a.t, nil
}

// searchAt is the address that asks the capsule at t for words: "the user input included
// as the query portion", spaces as %20 (protocol specification, "Input expected").
func searchAt(t target, words string) (address, error) {
	a := address{t: t, path: searchPath, query: escape(words, ""), asks: true}
	if len(a.String()) > maxRequest {
		return address{}, fmt.Errorf("what is asked for is too long for one Gemini request, which holds %d bytes with the address", maxRequest)
	}
	return a, nil
}

// promptAt is the address of a capsule's search without words: it answers with its prompt.
func promptAt(t target) address { return address{t: t, path: searchPath} }

// follow reads where a redirect leads: an absolute address, or one relative to from. "The
// client MUST NOT apply the query string to the new location" (protocol specification,
// "Redirection"), and a fragment is never sent.
func follow(from address, to string) (address, error) {
	if len(to) > maxLink {
		return address{}, errors.New("an address that is too long")
	}
	to = strings.TrimSpace(to)
	if to == "" {
		return address{}, errors.New("nowhere: it names no address")
	}
	base, err := url.Parse(from.String())
	if err != nil {
		return address{}, errors.New("an address that cannot be read")
	}
	base.RawQuery, base.ForceQuery = "", false
	next, err := base.Parse(to)
	if err != nil {
		return address{}, errors.New("an address that cannot be read")
	}
	if !strings.EqualFold(next.Scheme, "gemini") {
		return address{}, fmt.Errorf("an address of another kind (%s:), and strata follows a redirect only within Gemini", clean(next.Scheme, 32))
	}
	a, err := readAddress(next.String())
	if err != nil {
		return address{}, fmt.Errorf("an address that %v", err)
	}
	return a, nil
}

// isHostName says whether s, in lower case, can be dialled and written into a locator: a
// DNS name in ASCII, or an IP address.
func isHostName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	colons := strings.Contains(s, ":") // an IPv6 address: hex digits, colons, dots
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '.', c == '-', c == '_':
		case c == ':' && colons:
		default:
			return false
		}
	}
	return true
}

// respell writes a percent-encoded part of an address in its one spelling. marks are the
// characters that part may carry as they are beside the ones every part may.
func respell(part, marks string) string {
	var b strings.Builder
	for i := 0; i < len(part); i++ {
		c := part[i]
		if c == '%' && i+2 < len(part) && isHex(part[i+1]) && isHex(part[i+2]) {
			decoded := unhex(part[i+1])<<4 | unhex(part[i+2])
			if unreserved(decoded) {
				b.WriteByte(decoded)
			} else {
				b.WriteString("%" + strings.ToUpper(part[i+1:i+3]))
			}
			i += 2
			continue
		}
		if unreserved(c) || strings.IndexByte("!$&'()*+,;=:@"+marks, c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteString(percent(c))
	}
	return b.String()
}

// escape percent-encodes text for an address: letters, digits, "-", ".", "_", "~" and
// keep stand for themselves, every other byte is written as %XX.
func escape(text, keep string) string {
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		if c := text[i]; unreserved(c) || strings.IndexByte(keep, c) >= 0 {
			b.WriteByte(c)
		} else {
			b.WriteString(percent(c))
		}
	}
	return b.String()
}

func unreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c <= 'F':
		return c - 'A' + 10
	}
	return c - 'a' + 10
}

func percent(c byte) string {
	const digits = "0123456789ABCDEF"
	return string([]byte{'%', digits[c>>4], digits[c&15]})
}

// shownLink is a link of the user's for a failure or a trace: in the spelling it is asked
// in and without its query. One that cannot be asked is shown as it was given, without
// what may be a secret in it: a login before the host, and what follows a "?" or a "#".
func shownLink(text string) string {
	if a, err := readAddress(text); err == nil {
		return a.shown()
	}
	if cut := strings.IndexAny(text, "?#"); cut >= 0 {
		text = text[:cut] + "…"
	}
	return clean(login.ReplaceAllString(text, "$1"), 200)
}

// login is what stands between "//" and "@" before the host of an address.
var login = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*://)[^/@]*@`)

// clean makes text from outside fit to show: valid UTF-8 in one line, every run of blanks
// and of characters that do not print as one space, and at most most runes.
func clean(text string, most int) string {
	words := strings.FieldsFunc(strings.ToValidUTF8(text, "�"), func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	})
	runes := []rune(strings.Join(words, " "))
	if len(runes) > most {
		runes = append(runes[:most], '…')
	}
	return string(runes)
}
