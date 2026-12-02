package bittorrent

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// infohash names a torrent: the SHA-1 of its description (BEP 3).
type infohash [20]byte

// String writes an infohash as the network does: 40 hexadecimal digits, lower case.
func (h infohash) String() string { return hex.EncodeToString(h[:]) }

// locator is the address of a copy: the magnet link of its torrent and nothing more
// (BEP 9). Every BitTorrent program opens it.
// It names no tracker and carries no title: together with the row that showed the copy it
// is the copy's identity, the same at every survey.
func (h infohash) locator() string { return magnetStart + h.String() }

// name is what a copy under this infohash asserts: the infohash itself. It is stated
// without a profile: a torrent does not say how it was made, and the core compares.
func (h infohash) name() []sdk.Name { return []sdk.Name{{Scheme: scheme, Value: h.String()}} }

const (
	magnetStart = "magnet:?xt=urn:btih:"
	// maxLink is the longest link that is read. A magnet link with fifty trackers has a
	// few thousand bytes.
	maxLink = 64 << 10
)

// parseHex reads an infohash from 40 hexadecimal digits.
func parseHex(text string) (infohash, error) {
	var h infohash
	if len(text) != 2*len(h) {
		return h, fmt.Errorf("an infohash has %d hexadecimal digits, this has %d characters", 2*len(h), len(text))
	}
	if _, err := hex.Decode(h[:], []byte(text)); err != nil {
		return h, errors.New("an infohash is written in hexadecimal digits")
	}
	return h, nil
}

// parseMagnet reads the infohash out of a magnet link:
//
//	magnet:?xt=urn:btih:<40 hexadecimal digits, or 32 characters of base32>&dn=..&tr=..
//
// Only the infohash is read. The trackers a link names (tr) are never contacted and never
// shown: such an address can hold an account's key. So an error says nothing of the link
// but what is wrong with it.
func parseMagnet(link string) (infohash, error) {
	var none infohash
	if len(link) > maxLink {
		return none, fmt.Errorf("it is longer than the %d KiB strata reads of a link", maxLink>>10)
	}
	head, query, found := strings.Cut(link, "?")
	if !found || !strings.EqualFold(head, "magnet:") {
		return none, errors.New("it is not a magnet link (magnet:?xt=urn:btih:…)")
	}
	query, _, _ = strings.Cut(query, "#")
	onlyV2 := false
	for part := range strings.SplitSeq(query, "&") {
		key, value, _ := strings.Cut(part, "=")
		// "xt.1", "xt.2": a link can name several things (BEP 9 knows btih and btmh side
		// by side for one hybrid torrent).
		if key = strings.ToLower(key); key != "xt" && !strings.HasPrefix(key, "xt.") {
			continue
		}
		topic, err := url.QueryUnescape(value)
		if err != nil {
			continue
		}
		switch lower := strings.ToLower(topic); {
		case strings.HasPrefix(lower, "urn:btih:"):
			return parseTopic(topic[len("urn:btih:"):])
		case strings.HasPrefix(lower, "urn:btmh:"):
			onlyV2 = true
		}
	}
	if onlyV2 {
		return none, errors.New("it names a torrent of version 2 alone (urn:btmh), which strata does not ask about; " +
			"a link with urn:btih in it can be asked about")
	}
	return none, errors.New("it names no torrent (it has no xt=urn:btih:…)")
}

// parseTopic reads an infohash as a magnet link writes it: 40 hexadecimal digits, or the
// 32 characters of base32 that older links carry (BEP 9: "clients should also support the
// 32 character base32 encoded info-hash").
func parseTopic(text string) (infohash, error) {
	var h infohash
	switch len(text) {
	case 40:
		return parseHex(text)
	case 32:
		name, err := sdk.NameFromBase32(scheme, text)
		raw, _ := name.Bytes()
		if err != nil || len(raw) != len(h) {
			return h, errors.New("its infohash is not base32")
		}
		copy(h[:], raw)
		return h, nil
	}
	return h, fmt.Errorf("its infohash has %d characters, and an infohash has 40 hexadecimal digits or 32 of base32", len(text))
}
