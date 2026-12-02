package ed2k

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// server is a row whose address was accepted.
type server struct {
	row sdk.Source
	// addr is "host:port", the host in lower case: what is dialled, what people read in
	// traces and errors, and what a memo names.
	addr string
}

// newServer reads the address the user typed for a row: "host:port". An eD2k server has no
// port of its own that could be left out (4661 was the first one's; servers use many
// others, such as 4232, 4725 or 6082), so the port must be there.
func newServer(row sdk.Source) (server, error) {
	typed := strings.TrimSpace(row.Values[addressField])
	if typed == "" {
		return server{}, errors.New("the server has no address")
	}
	const how = "type it as host:port, like 203.0.113.5:4661"
	if len(typed) > 300 {
		return server{}, errors.New("the server's address is too long to be one; " + how)
	}
	if strings.Contains(typed, "|") || strings.Contains(typed, "://") {
		return server{}, errors.New("the server's address is a link; " + how)
	}
	// An IPv6 address has colons of its own and stands in brackets before the port.
	host, port, ok := strings.Cut(typed, ":")
	name := host
	if strings.HasPrefix(typed, "[") {
		if host, port, ok = strings.Cut(typed, "]:"); ok {
			name, host = host[1:], host+"]"
			ok = strings.Contains(name, ":")
		}
	}
	if !ok || strings.Contains(port, ":") {
		return server{}, errors.New("the server's address is not a host and a port; " + how +
			", an IPv6 address in brackets like [2001:db8::5]:4661")
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 || strings.TrimLeft(port, "0123456789") != "" {
		return server{}, errors.New("the port in the server's address is not a number from 1 to 65535; " + how)
	}
	host, name = strings.ToLower(host), strings.ToLower(name)
	if !isHostName(name) {
		return server{}, errors.New("the server's address has no host name strata can ask; " + how)
	}
	return server{row: row, addr: host + ":" + strconv.Itoa(number)}, nil
}

// isHostName reports whether text can be the name or address of a host, in lower case. It
// is no proof that such a host exists, only that nothing else hides in it. Names are ASCII:
// strata keeps a name the user typed in other letters in its xn-- form.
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

// isHash reports whether text is an eD2k hash as strata writes names: 32 lower-case hex
// digits.
func isHash(text string) bool {
	if len(text) != 32 {
		return false
	}
	for i := 0; i < len(text); i++ {
		if c := text[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// locator is the identity of a copy at a server row: the eD2k link of the file, the form
// every eD2k client opens, "ed2k://|file|<name>|<size>|<hash>|/". A file is hash and size.
// The name in a link is free text: a server picks one of those its users gave the file, and
// may pick another tomorrow. So the name field holds the hash again: fixed, derivable, and
// the same whether the copy was met by words or by hash.
func locator(hash string, size int64) string {
	return "ed2k://|file|" + hash + "|" + strconv.FormatInt(size, 10) + "|" + hash + "|/"
}

// readLocator is the inverse of locator. It refuses every other spelling: a locator is
// compared byte for byte.
func readLocator(link string) (hash string, size int64, ok bool) {
	rest, ok := strings.CutPrefix(link, "ed2k://|file|")
	if !ok {
		return "", 0, false
	}
	parts := strings.Split(rest, "|")
	if len(parts) != 4 || parts[3] != "/" || parts[0] != parts[2] || !isHash(parts[0]) {
		return "", 0, false
	}
	size, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || size < 1 || locator(parts[0], size) != link {
		return "", 0, false
	}
	return parts[0], size, true
}

// A memo says which server reported a copy and by which question: "<host:port> hash" or
// "<host:port> words". A row keeps its id when the user gives it another address, and a
// locator names no server, so only the memo tells that a copy was another server's. And
// only a server that has answered the question by hash with a yes is known to understand
// that question: see Locate.
const (
	byHash  = "hash"
	byWords = "words"
)

func memo(addr, question string) string { return addr + " " + question }

// readMemo returns what a memo says. A memo comes back through the interface: one that is
// not exactly what this plugin writes says nothing.
func readMemo(text string) (addr, question string) {
	addr, question, ok := strings.Cut(text, " ")
	if !ok || addr == "" || len(text) > 400 || (question != byHash && question != byWords) {
		return "", ""
	}
	return addr, question
}

// question is what one server is asked in one locate.
type question struct {
	server server
	// hashes are the hashes to ask for: the file's, then those of the copies the server's
	// row reported before. In practice they are one and the same.
	hashes []string
	// known holds the copies of this row to answer, by hash.
	known map[string][]copyKnown
}

// copyKnown is a copy this row reported before.
type copyKnown struct {
	locator string
	// proven says the server at the row's present address has answered the question by
	// hash with this copy before: it understands the question, so its "no" is one.
	proven bool
}

// questions works out what each server is asked about f, and counts the known copies that
// nobody is asked about: those of rows that are off or gone, those another server reported
// (the row has a new address since), and entries that are no copy of this plugin's.
func questions(servers []server, f sdk.File) (plan []question, left int) {
	wanted := f.Name(scheme)
	if !isHash(wanted) {
		wanted = "" // not a name this network knows: nothing to ask for by it
	}
	asked := map[[2]string]bool{}
	for _, s := range servers {
		q := question{server: s, known: map[string][]copyKnown{}}
		if wanted != "" {
			q.hashes = append(q.hashes, wanted)
		}
		for _, k := range f.Known {
			hash, _, readable := readLocator(k.Locator)
			from, how := readMemo(k.Memo)
			id := [2]string{k.Source, k.Locator}
			if k.Source != s.row.ID || !readable || (from != "" && from != s.addr) || asked[id] {
				continue
			}
			asked[id] = true
			q.known[hash] = append(q.known[hash], copyKnown{locator: k.Locator, proven: from == s.addr && how == byHash})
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
