package blossom

import (
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// server is a row whose address was accepted.
type server struct {
	row sdk.Source
	// base is the address every question starts with: "https://host" or "https://host:port",
	// host in lower case, no default port, no path. BUD-01: "All endpoints MUST be served
	// from the root of the domain".
	base string
	// host is the host and, if it is not the scheme's own, the port: what people call the
	// server in traces, errors and as the holder of a copy.
	host string
	// name is the host alone, to tell a detour on the server from a redirect elsewhere.
	name string
}

// locator is the address of a blob at this server, and with the row's id the identity of
// that copy. It has no file extension: a server must answer with and without one (BUD-01),
// and which extension fits is the server's guess, which may change.
func (s server) locator(hash string) string { return s.base + "/" + hash }

// hashOf returns the name in a locator this server's row was given before. It returns ""
// for a locator at another address: the row has moved since, and that copy is not here.
func (s server) hashOf(locator string) string {
	hash, here := strings.CutPrefix(locator, s.base+"/")
	if !here || !isHash(hash) {
		return ""
	}
	return hash
}

// maxAddress is the longest address taken from a setting or from a redirect.
const maxAddress = 2048

// newServer reads the address the user typed for a row: a host, "host:port", or either
// after "https://" or "http://". Anything else is refused in words the user can act on.
func newServer(row sdk.Source) (server, error) {
	typed := strings.TrimSpace(row.Values[addressField])
	if typed == "" {
		return server{}, errors.New("the server has no address")
	}
	if len(typed) > maxAddress {
		return server{}, errors.New("the server's address is too long to be one")
	}
	if !strings.Contains(typed, "://") {
		typed = "https://" + typed
	}
	u, err := url.Parse(typed)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Opaque != "" {
		return server{}, errors.New("the server's address is not one strata can ask: type it like blossom.example.org or https://blossom.example.org")
	}
	if u.User != nil {
		return server{}, errors.New("the server's address has a login in it: a Blossom server is asked without one")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return server{}, errors.New("the server's address has more than a host in it: a Blossom server answers at the top of its host, so leave out everything after the host")
	}
	name := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if !isHostName(name) {
		return server{}, errors.New("the server's address has no host name strata can ask: type it like blossom.example.org")
	}
	host := name
	if strings.Contains(name, ":") {
		host = "[" + name + "]" // an IPv6 address
	}
	if port := u.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return server{}, errors.New("the port in the server's address is not a number from 1 to 65535")
		}
		if number != defaultPort[u.Scheme] {
			host += ":" + strconv.Itoa(number)
		}
	}
	return server{row: row, base: u.Scheme + "://" + host, host: host, name: name}, nil
}

var defaultPort = map[string]int{"https": 443, "http": 80}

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

// isHash reports whether text is a SHA-256 as Blossom writes it: 64 lower-case hex digits.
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

// question is what one server is asked in one survey.
type question struct {
	server server
	// hashes are the names to ask for: the file's, and those of the copies the server's
	// row reported before. In practice they are one and the same.
	hashes []string
	// known holds the locators of those copies: only a known copy can be gone.
	known map[string]bool
}

// questions works out what each server is asked about f, and counts the known copies that
// nobody is asked about: those of rows that are off, gone or have another address now.
func questions(servers []server, f sdk.File) (plan []question, left int) {
	wanted := f.Name(scheme)
	if !isHash(wanted) {
		wanted = "" // not a name this network knows: nothing to ask for by it
	}
	asked := map[[2]string]bool{}
	for _, s := range servers {
		q := question{server: s, known: map[string]bool{}}
		if wanted != "" {
			q.hashes = append(q.hashes, wanted)
		}
		for _, k := range f.Known {
			hash := s.hashOf(k.Locator)
			if k.Source != s.row.ID || hash == "" {
				continue
			}
			asked[[2]string{k.Source, k.Locator}] = true
			q.known[k.Locator] = true
			if !slices.Contains(q.hashes, hash) {
				q.hashes = append(q.hashes, hash)
			}
		}
		if len(q.hashes) > 0 {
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
