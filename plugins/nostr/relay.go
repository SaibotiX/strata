package nostr

import (
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// relay is a row whose address was accepted.
type relay struct {
	row sdk.Source
	// address is the canonical form of what the user typed: "wss://host", with the port
	// only if it is not the scheme's own and the path only if there is one. It is shown in
	// traces and kept in a copy's memo, to tell later whether the row still names the relay
	// that showed the copy.
	address string
	// host is the host and, if it is not the scheme's own, the port: what people call the
	// relay, and the Host of its handshake.
	host string
	// dial is "host:port", for Host.Dial.
	dial string
	// secure says the connection is encrypted (wss).
	secure bool
	// target is the path asked for in the handshake, "/" at least.
	target string
	// about is the address of the relay's information document (NIP-11): "on the same
	// URI as the relay's websocket", over HTTP.
	about string
}

// maxAddress is the longest address taken from a setting or from an event.
const maxAddress = 2048

// newRelay reads the address the user typed for a row: "wss://host", "ws://host", each
// with a port and a path if the relay has them, or a bare host, which is asked encrypted.
// Anything else is refused in words the user can act on.
func newRelay(row sdk.Source) (relay, error) {
	typed := strings.TrimSpace(row.Values[addressField])
	if typed == "" {
		return relay{}, errors.New("the relay has no address")
	}
	if len(typed) > maxAddress {
		return relay{}, errors.New("the relay's address is too long to be one")
	}
	if !strings.Contains(typed, "://") {
		typed = "wss://" + typed
	}
	u, err := url.Parse(typed)
	if err != nil || (u.Scheme != "wss" && u.Scheme != "ws") || u.Opaque != "" {
		return relay{}, errors.New("the relay's address is not one strata can ask: type it like wss://relay.example.org")
	}
	if u.User != nil {
		return relay{}, errors.New("the relay's address has a login in it: strata asks a relay without one")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return relay{}, errors.New("the relay's address has parameters in it (a part after ? or #): strata asks a relay without them")
	}
	name := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if !isHostName(name) {
		return relay{}, errors.New("the relay's address has no host name strata can ask: type it like wss://relay.example.org")
	}
	host := name
	if strings.Contains(name, ":") {
		host = "[" + name + "]" // an IPv6 address
	}
	port := defaultPort[u.Scheme]
	if text := u.Port(); text != "" {
		port, err = strconv.Atoi(text)
		if err != nil || port < 1 || port > 65535 {
			return relay{}, errors.New("the port in the relay's address is not a number from 1 to 65535")
		}
	}
	r := relay{row: row, secure: u.Scheme == "wss", dial: host + ":" + strconv.Itoa(port), host: host}
	if port != defaultPort[u.Scheme] {
		r.host = r.dial
	}
	// The path goes into a request line: in its escaped form it holds no space and no
	// line end, whatever was typed.
	path := u.EscapedPath()
	if path == "/" {
		path = ""
	}
	r.target = path
	if r.target == "" {
		r.target = "/"
	}
	r.address = u.Scheme + "://" + r.host + path
	r.about = map[bool]string{true: "https", false: "http"}[r.secure] + "://" + r.host + r.target
	return r, nil
}

var defaultPort = map[string]int{"wss": 443, "ws": 80}

// isHostName reports whether text can be the name or address of a host, in lower case. It
// is no proof that such a host exists, only that nothing else hides in it. Names are ASCII:
// strata keeps a name the user typed in other letters in its xn-- form, so that is how it
// arrives here.
func isHostName(text string) bool {
	if text == "" || len(text) > 253 {
		return false
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && !strings.ContainsRune("-._:", rune(c)) {
			return false
		}
	}
	return true
}

// isHash reports whether text is a SHA-256 as strata writes it: 64 lower-case hex digits.
func isHash(text string) bool {
	if len(text) != 64 {
		return false
	}
	for i := 0; i < len(text); i++ {
		if c := text[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// memo is what a copy carries for its re-check: the SHA-256 the event stated, without
// which a relay cannot be asked, and the address of the relay that showed the event. The
// locator cannot say either: it is an address of the event's choosing.
func (r relay) memo(hash string) string { return hash + " " + r.address }

// remembered reads a memo this relay's row wrote before. It returns "" for a memo that is
// none, and for one of another relay: the row has moved since, and what the relay it names
// now does not show says nothing about what the old one showed.
func (r relay) remembered(memo string) string {
	hash, address, ok := strings.Cut(memo, " ")
	if !ok || !isHash(hash) || address != r.address {
		return ""
	}
	return hash
}

// question is what one relay is asked in one survey.
type question struct {
	relay relay
	// hash is the SHA-256 to ask for: the file's, or without one the name the relay's row
	// reported a copy under before.
	hash string
	// known holds the locators of the copies this relay showed under that name: only a
	// known copy can be gone.
	known []string
}

// questions works out what each relay is asked about f, and counts the known copies that
// nobody is asked about: those of rows that are off, gone or at another address now, and
// those whose memo names another file than the one asked for.
func questions(relays []relay, f sdk.File) (plan []question, left int) {
	wanted := f.Name(scheme)
	if !isHash(wanted) {
		wanted = "" // not a name this network knows: nothing to ask for by it
	}
	asked := map[[2]string]bool{}
	for _, r := range relays {
		q := question{relay: r, hash: wanted}
		for _, k := range f.Known {
			hash := r.remembered(k.Memo)
			if k.Source != r.row.ID || hash == "" {
				continue
			}
			if q.hash == "" {
				q.hash = hash
			}
			if hash != q.hash {
				continue // a file has one SHA-256: a copy under another is not this question's
			}
			if !asked[[2]string{k.Source, k.Locator}] {
				asked[[2]string{k.Source, k.Locator}] = true
				q.known = append(q.known, k.Locator)
			}
		}
		if q.hash != "" {
			plan = append(plan, q)
		}
	}
	seen := map[[2]string]bool{}
	for _, k := range f.Known {
		id := [2]string{k.Source, k.Locator}
		if !asked[id] && !seen[id] {
			left++
		}
		seen[id] = true
	}
	return plan, left
}
