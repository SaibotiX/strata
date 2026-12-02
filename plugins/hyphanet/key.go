package hyphanet

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

// A Hyphanet key is text: a type, "@", and for every type but KSK three numbers in the
// node's own base64, with a path behind them.
//
//	CHK@<routing key>,<crypto key>,<extra>[/<file name>]
//	SSK@<public key hash>,<crypto key>,<extra>/<name>[/<path>]
//	USK@<public key hash>,<crypto key>,<extra>/<name>/<edition>[/<path>]
//	KSK@<words>
//
// This file reads a link of the user's as far as strata must understand it, and no further:
// the node is the one that knows keys, and it is sent what the user gave.

const (
	// schemeCHK is the scheme of a file's own key: the routing key, the crypto key and the
	// extra bytes of a CHK, 69 bytes, as the manifest's Locate lists it.
	schemeCHK = "chk"
	// locatorPrefix stands before a key strata made itself: of the prefixes the node takes
	// it is the one every program of the network writes.
	locatorPrefix = "freenet:"
	// chkBytes is the length of a CHK: 32 bytes routing key, 32 crypto key, 5 extra.
	chkBytes = 32 + 32 + 5
	// maxKeyText bounds a key that is sent: the node reads a line of 4096 bytes at most
	// (FCPConnectionInputHandler), and "URI=" stands before it.
	maxKeyText = 4000
	// shownRunes bounds a link where it is named in a sentence.
	shownRunes = 240
)

// prefixes are what the node itself takes before a key, and so the kinds of link the
// manifest lists.
var prefixes = []string{"freenet", "hyphanet", "hypha"}

// nodeBase64 is base64 as the node writes it: "~" and "-" for the last two digits, and no
// padding (freenet.support.Base64).
var nodeBase64 = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789~-").WithPadding(base64.NoPadding)

// key is one key as it is asked about.
type key struct {
	// ask is what the node is sent: the key behind the prefix, without what follows a "?".
	// A USK that names an edition is asked as the SSK of that edition (see usk).
	ask string
	// page is the key as the node's own pages take it in an address: as given.
	page string
	// chk holds the 69 bytes of a CHK, and is nil for every other type.
	chk []byte
}

// readLink reads a link the user gave, or a locator strata reported before. It returns an
// error that says in words what is wrong, without the link: the caller names that.
func readLink(link string) (key, error) {
	name, rest, found := strings.Cut(strings.TrimSpace(link), ":")
	if !found || !isPrefix(name) {
		return key{}, fmt.Errorf("it does not start with freenet:, hyphanet: or hypha:")
	}
	return readKey(rest)
}

func isPrefix(name string) bool {
	for _, p := range prefixes {
		if strings.EqualFold(name, p) {
			return true
		}
	}
	return false
}

// readKey reads a key as it stands behind the prefix.
func readKey(text string) (key, error) {
	text, _, _ = strings.Cut(text, "?") // the node drops it too: a "?" in a name is written %3F
	if text == "" {
		return key{}, fmt.Errorf("no key follows the prefix")
	}
	if len(text) > maxKeyText {
		return key{}, fmt.Errorf("it is longer than a key the node reads (%d bytes)", maxKeyText)
	}
	if !utf8.ValidString(text) || strings.ContainsFunc(text, unicode.IsControl) {
		return key{}, fmt.Errorf("it holds characters no key has")
	}
	kind, rest, found := strings.Cut(text, "@")
	kind = strings.ToUpper(kind)
	if !found || (kind != "CHK" && kind != "SSK" && kind != "USK" && kind != "KSK") {
		return key{}, fmt.Errorf("no key of Hyphanet follows the prefix: one starts with CHK@, SSK@, USK@ or KSK@")
	}
	k := key{ask: kind + "@" + rest, page: kind + "@" + rest}
	if kind == "KSK" {
		if strings.Trim(rest, "/") == "" {
			return key{}, fmt.Errorf("a KSK@ key needs the words it is made of")
		}
		return k, nil
	}
	numbers, path, _ := strings.Cut(rest, "/")
	if kind == "CHK" {
		// The node cuts a file ending off a CHK (CHK@…,…,….html), from times when keys
		// were written so.
		if dot := strings.LastIndex(numbers, "."); dot >= 0 {
			numbers = numbers[:dot]
		}
	}
	raw, err := readNumbers(numbers)
	if err != nil {
		return key{}, err
	}
	switch kind {
	case "CHK":
		k.chk = raw
	case "SSK":
		if path == "" {
			return key{}, fmt.Errorf("an SSK@ key needs a name behind its numbers: SSK@…,…,…/name")
		}
	case "USK":
		ask, err := usk(numbers, path)
		if err != nil {
			return key{}, err
		}
		k.ask = ask
	}
	return k, nil
}

// readNumbers reads the three numbers of a key and returns their bytes in a row.
func readNumbers(text string) ([]byte, error) {
	parts := strings.Split(text, ",")
	if len(parts) != 3 {
		return nil, fmt.Errorf("a key has three numbers with commas between them, and this one has %d", len(parts))
	}
	var raw []byte
	for i, want := range []int{32, 32, 5} {
		part, err := nodeBase64.DecodeString(parts[i])
		if err != nil || len(part) != want {
			return nil, fmt.Errorf("the %s number of the key is not %d bytes in the node's base64", [3]string{"first", "second", "third"}[i], want)
		}
		raw = append(raw, part...)
	}
	return raw, nil
}

// usk returns what the node is asked for a USK. A USK names a site and an edition, and
// means "this edition or a newer one": asked so, a node that knows a newer edition answers
// with a redirect and never says whether the named one is there. The link is the user's
// word that the file lies at that edition, so the question is about that edition alone,
// which is the SSK "name-edition". A negative edition means "the newest, at least this
// one" and names no edition: it is asked as it stands, and the node's redirect is told.
func usk(numbers, path string) (string, error) {
	name, rest, _ := strings.Cut(path, "/")
	edition, rest, more := strings.Cut(rest, "/")
	n, err := strconv.ParseInt(edition, 10, 64)
	if name == "" || err != nil {
		return "", fmt.Errorf("a USK@ key needs a name and an edition behind its numbers: USK@…,…,…/name/7/")
	}
	if n < 0 {
		return "USK@" + numbers + "/" + path, nil
	}
	ask := "SSK@" + numbers + "/" + name + "-" + edition
	if more {
		ask += "/" + rest // the slash too: behind it the node looks for the site's first page
	}
	return ask, nil
}

// chkText writes the 69 bytes of a CHK as the node does: CHK@…,…,…
func chkText(raw []byte) string {
	return "CHK@" + nodeBase64.EncodeToString(raw[:32]) + "," + nodeBase64.EncodeToString(raw[32:64]) + "," + nodeBase64.EncodeToString(raw[64:])
}

// chkName states a CHK as a name of a copy: the value is the key's own bytes.
func chkName(raw []byte) sdk.Name {
	return sdk.Name{Scheme: schemeCHK, Value: hex.EncodeToString(raw)}
}

// ownKey makes the key that is asked about from a name the file has: the name's bytes are
// the key's three numbers. The key under the file's name (profileNamed) is asked for as
// those numbers, a slash and the name, so it needs the name the core hands over with it.
func ownKey(name sdk.Name, label string) (key, error) {
	raw, err := name.Bytes()
	if err != nil || len(raw) != chkBytes {
		return key{}, fmt.Errorf("it is not the %d bytes of a key", chkBytes)
	}
	text := chkText(raw)
	if name.Profile == profileNamed {
		if err := nameFits(label); err != nil {
			return key{}, fmt.Errorf("it is the key under the file's name, and %v", err)
		}
		text += "/" + nameInKey(label)
	}
	return key{ask: text, page: text, chk: raw}, nil
}

// nameFits says whether a file's name can be sent to the node in a line of a message and
// stand behind a key, in words that do not hold the name. A line break in a name would
// begin a field of its own in the message that hands the file over.
func nameFits(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("strata was told no name for the file")
	case len(name) > maxNameBytes:
		return fmt.Errorf("the file's name is longer than %d bytes", maxNameBytes)
	case !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl):
		return fmt.Errorf("the file's name holds a line break or another character that cannot stand in a message to the node")
	case strings.Contains(name, "/"):
		return fmt.Errorf("the file's name holds a slash, which a node takes in no file name")
	}
	return nil
}

// nameInKey writes a file's name as it stands behind a key: every byte but letters, digits
// and "*-._" as a percent sign and two hexadecimal digits. The node writes these four and
// the letters and digits as they are, and reads every escape back as its byte; it leaves
// most letters beyond ASCII as they are too, by a rule of its own that this form does
// not depend on.
func nameInKey(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', strings.IndexByte("*-._", c) >= 0:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02x", c)
		}
	}
	return b.String()
}

// pageAddress returns where the node's own pages show a key, on this computer.
func pageAddress(port int, k key) string {
	var b strings.Builder
	for i := 0; i < len(k.page); i++ {
		c := k.page[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', strings.IndexByte("-._~@,/%!$&'()*+;=:", c) >= 0:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return "http://127.0.0.1:" + strconv.Itoa(port) + "/" + b.String()
}

// shown makes a link fit to stand in a sentence or a trace line: one line, bounded.
func shown(link string) string {
	link = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(link, "?"))
	if utf8.RuneCountInString(link) > shownRunes {
		link = string([]rune(link)[:shownRunes]) + "…"
	}
	return link
}
