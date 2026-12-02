package nostr

// A file-metadata event (NIP-94, kind 1063) and what strata takes from it.
//
// An event is written by a stranger and its signature is not verified here (the standard
// library has no secp256k1), so nothing is presented as proven of its author, who is not
// named at all. What is reported is: this relay showed an event that says a file with this
// SHA-256 is at this address.
//
//	url      an address of the file. An event can carry several (a project's own
//	         release page and a mirror): each is an address the event names.
//	x        "the SHA-256 hexencoded string of the file": the name of the bytes at url.
//	ox       the SHA-256 "of the original file, before any transformations done by the
//	         upload server": a name of other bytes than those at url, so it is never
//	         stated and never asked by.
//	size     "size of file in bytes"
//	content  "a description of the file content", with summary and alt as its stand-ins
//	magnet, i, fallback, thumb, image and the rest are not read: a magnet link or an
//	         infohash is a lead for another network, and leads do not cross networks.

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// fileMetadata is the kind of a file-metadata event (NIP-94).
	fileMetadata = 1063
	// maxAddresses is how many addresses are taken from one event.
	maxAddresses = 8
	// maxTitle is the most of an event's description shown, in runes.
	maxTitle = 120
)

// wireEvent is an event as a relay sends it, of which strata reads four fields. The id,
// the publisher's key and the signature are not looked at.
type wireEvent struct {
	Kind      *int64     `json:"kind"`
	CreatedAt *int64     `json:"created_at"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
}

// event is what one file-metadata event states.
type event struct {
	// hash is the SHA-256 of its x tags in lower-case hex; "" when it states none.
	hash string
	// torn says its x tags state more than one SHA-256: a file has one, so the event
	// contradicts itself and names nothing.
	torn bool
	// addresses are the addresses it names that strata accepts, each with the host that
	// would hold the copy; refused counts those it does not accept.
	addresses []address
	refused   int
	size      int64     // 0 when it states none, or states several
	born      time.Time // created_at, the publisher's claim; zero when it cannot be true
	title     string
}

// address is an address an event names.
type address struct{ locator, holder string }

// readEvent reads an event from its JSON. It returns false for what is no event of kind
// 1063: other JSON, another kind, fields of the wrong type.
func readEvent(raw json.RawMessage, now time.Time) (event, bool) {
	var w wireEvent
	if json.Unmarshal(raw, &w) != nil || w.Kind == nil || *w.Kind != fileMetadata || w.CreatedAt == nil {
		return event{}, false
	}
	e := event{title: clean(w.Content, maxTitle)}
	// A date before Nostr existed or after now is nobody's claim worth passing on.
	if at := time.Unix(*w.CreatedAt, 0).UTC(); *w.CreatedAt > 0 && !at.Before(born) && !at.After(now) {
		e.born = at
	}
	sizes := 0
	var summary, alt string
	for _, tag := range w.Tags {
		if len(tag) < 2 {
			continue
		}
		switch value := tag[1]; tag[0] {
		case "x":
			hash := strings.ToLower(value)
			switch {
			case !isHash(hash) || hash == e.hash:
			case e.hash == "":
				e.hash = hash
			default:
				e.torn = true
			}
		case "url":
			switch a, ok := accept(value); {
			case !ok:
				e.refused++
			case len(e.addresses) < maxAddresses && !slices.Contains(e.addresses, a):
				e.addresses = append(e.addresses, a)
			}
		case "size":
			size := sizeOf(value)
			if sizes++; sizes > 1 && size != e.size {
				size = 0 // two sizes for one file: neither is stated
			}
			e.size = size
		case "summary":
			if summary == "" {
				summary = value
			}
		case "alt":
			if alt == "" {
				alt = value
			}
		}
	}
	for _, stand := range []string{summary, alt} {
		if e.title == "" {
			e.title = clean(stand, maxTitle)
		}
	}
	return e, true
}

// sizeOf reads a size in bytes: digits only, no sign, no fraction, nothing a person would
// not call a size. 0 means the text states none.
func sizeOf(text string) int64 {
	if text == "" || len(text) > 18 || strings.Trim(text, "0123456789") != "" {
		return 0
	}
	size, _ := strconv.ParseInt(text, 10, 64)
	return size
}

// accept decides whether an address an event names is one strata reports, and returns it
// as given with the host that would hold the copy. It must be an http or https address of
// bounded length, in characters that print, without a login, on a host with a public name:
// an event is written by a stranger, and an address on the reader's own computer or
// network (such as "http://localhost:8000/blobs/…") names no copy a stranger can know of.
func accept(given string) (address, bool) {
	if given == "" || len(given) > maxAddress || !utf8.ValidString(given) ||
		strings.IndexFunc(given, func(r rune) bool { return r == ' ' || !unicode.IsPrint(r) }) >= 0 {
		return address{}, false
	}
	u, err := url.Parse(given)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.User != nil {
		return address{}, false
	}
	name := strings.ToLower(u.Hostname())
	if !isPublicName(name) {
		return address{}, false
	}
	holder := name
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return address{}, false
		}
		holder += ":" + port
	}
	return address{locator: given, holder: holder}, true
}

// inward are the top-level names that lead into the reader's own computer or network and
// never out to the internet (RFC 6761, 6762, 8375 and the top-level names kept free for
// private use).
var inward = map[string]bool{"localhost": true, "local": true, "internal": true, "lan": true, "home": true, "corp": true, "arpa": true}

// isPublicName reports whether a host, in lower case, is written as a name of the public
// internet: labels of letters, digits and hyphens, at least two, the last one a top-level
// name. That leaves out every way of writing a number as an address (127.0.0.1, 0x7f.1,
// [::1]), single names, and names that stay inside a network.
func isPublicName(host string) bool {
	labels := strings.Split(host, ".")
	if len(host) > 253 || len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	top := labels[len(labels)-1]
	return !inward[top] && (strings.HasPrefix(top, "xn--") || strings.Trim(top, "abcdefghijklmnopqrstuvwxyz") == "")
}

// sightings turns the events one relay showed into the copies to report: one for every
// address, however many events name it. Where the events about one address disagree on the
// SHA-256 or on the size, none is stated; the date is the earliest any of them claims, the
// title the first one offered. limit is the most to return; 0 for all.
func sightings(r relay, events []event, limit int) []sdk.Sighting {
	type claim struct {
		copy   sdk.Sighting
		hashes map[string]bool
		sizes  map[int64]bool
	}
	claims := map[string]*claim{}
	var order []*claim
	for _, e := range events {
		if e.torn {
			continue
		}
		for _, a := range e.addresses {
			c := claims[a.locator]
			if c == nil {
				if limit > 0 && len(order) == limit {
					continue
				}
				c = &claim{hashes: map[string]bool{}, sizes: map[int64]bool{}, copy: sdk.Sighting{
					Source:  r.row.ID,
					Locator: a.locator,
					// The holder is the event's word, not the host's: the host was not asked.
					Holder: a.holder + " (an event at " + r.host + " says so)",
					Copies: 1,
				}}
				claims[a.locator] = c
				order = append(order, c)
			}
			if e.hash != "" {
				c.hashes[e.hash] = true
			}
			if e.size != 0 {
				c.sizes[e.size] = true
			}
			if c.copy.Title == "" {
				c.copy.Title = e.title
			}
			if !e.born.IsZero() && (c.copy.Born.IsZero() || e.born.Before(c.copy.Born)) {
				c.copy.Born = e.born
			}
		}
	}
	found := make([]sdk.Sighting, 0, len(order))
	for _, c := range order {
		if len(c.hashes) == 1 {
			for hash := range c.hashes {
				// Hearsay: the event is a stranger's word about bytes on somebody else's
				// server, at an address the stranger chose. Neither the relay nor that
				// server vouches for it.
				c.copy.Names, c.copy.Proof, c.copy.Memo = []sdk.Name{{Scheme: scheme, Value: hash}}, sdk.Hearsay, r.memo(hash)
			}
		}
		if len(c.sizes) == 1 {
			for size := range c.sizes {
				c.copy.Size = size
			}
		}
		found = append(found, c.copy)
	}
	return found
}
