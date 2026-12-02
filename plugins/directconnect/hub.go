package directconnect

// A hub row: its address, which says the protocol and how the connection is protected,
// the nick, the password; and the identity of a copy: its locator and its memo.

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/SaibotiX/strata/sdk"
)

// protocol is one of the two a hub speaks.
type protocol int

const (
	adc protocol = iota
	nmdc
)

// The schemes of a hub's address. "dchub" is NMDC's own, "nmdc" a second spelling some
// programs write, "nmdcs" NMDC inside TLS, which hub lists and clients write so; "adc" and
// "adcs" are ADC's (ADC specification, 3.1; ADC extensions, 3.23).
var schemes = map[string]struct {
	proto  protocol
	secure bool
	canon  string
}{
	"adc":   {adc, false, "adc"},
	"adcs":  {adc, true, "adcs"},
	"dchub": {nmdc, false, "dchub"},
	"nmdc":  {nmdc, false, "dchub"},
	"nmdcs": {nmdc, true, "nmdcs"},
}

// nmdcPort is the port of an NMDC hub whose address names none ("Hub port defaults to
// 411", NMDC specification, 4.1). ADC has no such port: an address without one is refused.
const nmdcPort = 411

// defaultNick is the nick of a row that names none: the fixed word, nothing of the person.
const defaultNick = "strata"

// hub is a row whose values were accepted.
type hub struct {
	row    sdk.Source
	proto  protocol
	secure bool
	// addr is "host:port", the host in lower case: what is dialled, what a certificate and
	// a wish for quiet are kept for, and what people read in traces and errors.
	addr string
	// url is the address in one spelling, "scheme://host:port": what a memo names.
	url string
	// pin is the fingerprint the address states for the hub's certificate (kp=SHA256/...),
	// as lower-case hex, or empty.
	pin      string
	nick     string
	password string
	// plain lets the password of an NMDC hub travel on a connection that is not encrypted.
	plain bool
	text  charset
}

// newHub reads what the user entered for a row.
func newHub(row sdk.Source) (hub, error) {
	h := hub{row: row, password: row.Values[passwordField], plain: row.Values[plainField] == "true"}
	typed := strings.TrimSpace(row.Values[addressField])
	const how = "type it like adcs://hub.example:1511 or dchub://hub.example:411"
	switch {
	case typed == "":
		return hub{}, errors.New("the hub has no address")
	case len(typed) > 400:
		return hub{}, errors.New("the hub's address is too long to be one; " + how)
	}
	if !strings.Contains(typed, "://") {
		typed = "dchub://" + typed // how NMDC hubs were written before there was another protocol
	}
	u, err := url.Parse(typed)
	if err != nil || u.Host == "" {
		return hub{}, errors.New("the hub's address cannot be read; " + how)
	}
	scheme, known := schemes[strings.ToLower(u.Scheme)]
	if !known {
		return hub{}, fmt.Errorf("the hub's address begins with %q, which is no Direct Connect address: "+
			"strata knows adc://, adcs://, dchub:// and nmdcs://", clean(u.Scheme, 20)+"://")
	}
	h.proto, h.secure = scheme.proto, scheme.secure
	if u.User != nil || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return hub{}, errors.New("the hub's address holds more than a host and a port; " + how)
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if !isHostName(host) {
		return hub{}, errors.New("the hub's address has no host name strata can ask; " + how)
	}
	number := nmdcPort
	if port != "" {
		number, err = strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return hub{}, errors.New("the port in the hub's address is not a number from 1 to 65535; " + how)
		}
	} else if h.proto == adc {
		return hub{}, errors.New("the hub's address names no port, and ADC has none of its own; " + how)
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // an IPv6 address
	}
	h.addr = host + ":" + strconv.Itoa(number)
	h.url = scheme.canon + "://" + h.addr
	if h.pin, err = keyprint(u, h.secure); err != nil {
		return hub{}, err
	}
	if h.nick, err = nickOf(row.Values[nickField]); err != nil {
		return hub{}, err
	}
	if h.text, err = charsetOf(row.Values[charsetField]); err != nil {
		return hub{}, err
	}
	if h.proto == nmdc {
		if _, fits := h.text.encode(h.nick); !fits {
			return hub{}, fmt.Errorf("the nick has letters the hub's character set (%s) cannot write", h.text.name)
		}
		if strings.ContainsAny(h.password, "|") {
			return hub{}, errors.New("the password holds the character |, which no NMDC hub can be sent")
		}
	}
	return h, nil
}

// keyprint reads the "kp" of a hub's address: the hash the address states for the hub's
// certificate, "a hash name, followed by a forward slash (/), followed by the
// Base32-encoded cryptographic hash of the certificate. The hash used shall be SHA256"
// (ADC extensions, 3.16). It returns the fingerprint as a pin is written, in lower-case hex.
func keyprint(u *url.URL, secure bool) (string, error) {
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", errors.New("what follows the ? in the hub's address cannot be read")
	}
	stated, has := query["kp"]
	if !has {
		return "", nil
	}
	if !secure {
		return "", errors.New("the hub's address states a keyprint (kp=), which only an encrypted connection can be " +
			"held against: write the address with adcs:// or nmdcs://, or leave the keyprint out")
	}
	if len(stated) != 1 {
		return "", errors.New("the hub's address states more than one keyprint (kp=)")
	}
	name, value, _ := strings.Cut(stated[0], "/")
	if !strings.EqualFold(name, "SHA256") {
		return "", fmt.Errorf("the keyprint in the hub's address is of the hash %q; strata checks a hub's certificate "+
			"by SHA256 alone, the one hash the protocol names: ask the hub's keeper for the address with kp=SHA256/…", clean(name, 20))
	}
	named, err := sdk.NameFromBase32("sha256", value)
	if err != nil || len(named.Value) != sdk.PinLength {
		return "", errors.New("the keyprint in the hub's address is not a SHA256 in base32, which has 52 characters: " +
			"copy the address again, whole")
	}
	return named.Value, nil
}

// security is how the connection to the hub is protected: not at all; held against the one
// certificate the address states; or encrypted to whoever answers, which the session then
// holds against the certificate this hub showed before (sdk.FirstUse).
func (h hub) security() sdk.Security {
	switch {
	case !h.secure:
		return sdk.Security{Mode: sdk.Plain}
	case h.pin != "":
		return sdk.Security{Mode: sdk.Pinned, Pin: h.pin}
	}
	return sdk.Security{Mode: sdk.Unverified}
}

// nickOf reads the nick of a row. A nick is one word: both protocols end it at a space, and
// NMDC writes its commands with $ and | and a chat line with < and >.
func nickOf(typed string) (string, error) {
	nick := strings.TrimSpace(typed)
	if nick == "" {
		return defaultNick, nil
	}
	if len(nick) > 64 {
		return "", errors.New("the nick is longer than 64 bytes")
	}
	for _, r := range nick {
		if unicode.IsSpace(r) || !unicode.IsPrint(r) || strings.ContainsRune("$|<>", r) {
			return "", errors.New("the nick must be one word, without spaces and without the characters $ | < >")
		}
	}
	return nick, nil
}

// shown is the nick as a conversation shows it. A nick the user chose is the name of an
// account, or the name they go by at hubs: it is masked. The fixed word is nobody's.
func (h hub) shown() string {
	if h.nick == defaultNick {
		return defaultNick
	}
	return "***"
}

// mask removes the password and a nick of the user's own from text that is shown,
// wherever they stand: a hub repeats what it was sent ("Your nick ... is taken").
func (h hub) mask(text string) string {
	first, second := h.password, ""
	if h.nick != defaultNick {
		second = h.nick
	}
	if len(second) > len(first) {
		first, second = second, first // the longer one first: it may hold the other
	}
	for _, hidden := range []string{first, second} {
		if hidden != "" {
			text = strings.ReplaceAll(text, hidden, "***")
		}
	}
	return text
}

// fit makes text of a hub fit to show: masked, then cleaned and cut, in this order, so
// that no half of a secret is left at the cut.
func (h hub) fit(text string, most int) string { return clean(h.mask(text), most) }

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

// tthLength is the length of a Tiger tree hash in base32: 24 bytes, 39 characters.
const tthLength = 39

// isTTH reports whether text is a Tiger tree hash as the network writes one: 39 characters
// of base32, in upper case.
func isTTH(text string) bool {
	canon, ok := readTTH(text)
	return ok && canon == text
}

// readTTH reads a Tiger tree hash a hub's user stated and returns it in the one spelling
// strata writes: upper case, and with the three bits that the last character has to spare
// at zero, so that one hash has one locator whoever wrote it.
func readTTH(text string) (string, bool) {
	if len(text) != tthLength {
		return "", false
	}
	name, err := sdk.NameFromBase32(scheme, text)
	if err != nil || len(name.Value) != 48 {
		return "", false
	}
	return name.Base32(), true
}

// locator is the identity of a copy at a hub row: the magnet link of the file's Tiger tree
// hash and its size, which every Direct Connect program takes and searches its hubs for.
// One spelling: the hash in upper-case base32, then the size, and nothing else. No file
// name: users call one file by many names, and a hub's answer may bring another tomorrow.
func locator(tth string, size int64) string {
	return "magnet:?xt=urn:tree:tiger:" + tth + "&xl=" + strconv.FormatInt(size, 10)
}

// clean makes text from outside fit to show: valid UTF-8, on one line, without characters
// that do not print or that turn the direction of text, and no longer than most runes.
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
