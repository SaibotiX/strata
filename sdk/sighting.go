package sdk

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"time"
)

// Name is what one scheme calls some exact bytes. Value is always the raw name in lower-case
// hexadecimal, for most schemes a digest, whatever text form the network itself prefers: a
// plugin renders base32, base64 or a link when it talks to its network, and converts back
// when it reports.
type Name struct {
	Scheme string `json:"scheme"`
	Value  string `json:"value"`
	// Profile is set on a name of the file's own that a Namer computed: the fixed settings
	// the name holds under, such as how the bytes were cut into blocks. The same bytes have
	// another name under another profile, so a file can have several names of one scheme,
	// and a copy whose name equals none of them may still be the file, made with settings
	// strata does not know. A network leaves Profile empty in the names it reports for a
	// copy: a copy does not say how it was made, and the core compares values alone.
	Profile string `json:"profile,omitempty"`
}

// Label is the pseudo-scheme a manifest lists in Locate when the network can be asked by
// file name and size. Asking that way tells strangers the name, so the user can forbid it.
const Label = "label"

// Bytes returns the raw digest.
func (n Name) Bytes() ([]byte, error) { return hex.DecodeString(n.Value) }

// Base32 returns the digest in RFC 4648 base32, upper case, without padding: the form
// Gnutella, Direct Connect and magnet links use. It returns "" for a malformed value.
func (n Name) Base32() string {
	raw, err := n.Bytes()
	if err != nil {
		return ""
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
}

// Base64 returns the digest in standard padded base64: the form of HTTP digest fields and
// subresource integrity. It returns "" for a malformed value.
func (n Name) Base64() string {
	raw, err := n.Bytes()
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// NameFromBytes makes a Name from a raw digest.
func NameFromBytes(scheme string, raw []byte) Name {
	return Name{Scheme: scheme, Value: hex.EncodeToString(raw)}
}

// NameFromBase32 makes a Name from RFC 4648 base32 in either case, padded or not.
func NameFromBase32(scheme, text string) (Name, error) {
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(trimPad(upper(text)))
	if err != nil {
		return Name{}, err
	}
	return NameFromBytes(scheme, raw), nil
}

// NameFromBase64 makes a Name from standard base64, padded or not.
func NameFromBase64(scheme, text string) (Name, error) {
	raw, err := base64.RawStdEncoding.DecodeString(trimPad(text))
	if err != nil {
		return Name{}, err
	}
	return NameFromBytes(scheme, raw), nil
}

func trimPad(s string) string {
	for len(s) > 0 && s[len(s)-1] == '=' {
		s = s[:len(s)-1]
	}
	return s
}

func upper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'a' <= c && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
	}
	return string(b)
}

// Proof says how the names of a sighting are bound to the copy.
type Proof string

const (
	// Asserted: whoever holds the copy, or the index that lists it, says the copy has
	// these names. The source that was asked speaks for itself.
	Asserted Proof = "asserted"
	// Addressed: the network finds the copy by the name itself, so fetching it would
	// verify it.
	Addressed Proof = "addressed"
	// Hearsay: somebody else says the copy has these names. The source that was asked
	// only passes on a statement anyone could have made (a note on a relay, a post) about
	// a copy at an address of the writer's choosing; neither it nor the holder vouches
	// for the statement. People are shown such a copy as said to be the file, and it
	// never counts as the file: not when it is reported, and not when it goes.
	Hearsay Proof = "hearsay"
)

// Sighting is one copy a network reports. A plugin fills in what the network told it and
// nothing else; the core compares Names and Size with the passport and decides whether the
// copy is the file that was asked for.
type Sighting struct {
	// Source is the source that reported the copy: the id of a source row from Settings,
	// or a name the plugin chooses for a source that is not a row. Empty for a network
	// that is a single source.
	Source string `json:"source,omitempty"`
	// Locator is a canonical URI leading to the copy. Together with Source it is the
	// copy's identity across surveys, so it must be stable, and it never holds a secret of
	// a row or a setting. A link the user gave is reported under its own text, as given.
	// Where the network has no URI scheme of its own, the plugin mints one under its id.
	Locator string `json:"locator"`
	// Address is a web address (http or https) at which the copy can be opened today,
	// for a network whose Locator is none a browser or another program opens: where the
	// copy is fetched from at the server its holder uses now. It is no part of the copy's
	// identity and may differ at the next survey; the one last reported is shown. Like the
	// Locator it never holds a secret of a row or a setting, and opening it is the user's
	// act alone: strata never contacts it. Empty where the Locator can be opened itself.
	Address string `json:"address,omitempty"`
	// Via is the Locator of the link in File.Known that led to this copy, when the copy is
	// reported under another source or locator than the link's own: a capture of an address
	// the user gave, the providers of a content id. It ties the copy to the user's link:
	// the link then counts as checked, and the copy goes when the user takes the link back.
	Via string `json:"via,omitempty"`
	// Title is what the network calls the copy.
	Title string `json:"title,omitempty"`
	// Size in bytes; 0 when the network does not say.
	Size int64 `json:"size,omitempty"`
	// SizeApprox marks a size that is rounded or includes encoding overhead.
	SizeApprox bool `json:"size_approx,omitempty"`
	// Born is the earliest time the network vouches the copy existed; zero when unknown.
	Born time.Time `json:"born,omitzero"`
	// BornWitnessed says a third party saw the copy at the time in Born and recorded that
	// itself, as an archive does when it captures a page. Without it Born is a claim,
	// which can be set to any date: what the holder says about its own copy, or, of a
	// copy on hearsay, what whoever made the statement says.
	BornWitnessed bool `json:"born_witnessed,omitempty"`
	// Holder says who holds the copy, in the network's own terms, for people.
	Holder string `json:"holder,omitempty"`
	// Copies is the number of holders the network reports for this locator (seeders,
	// providers, mirrors); 0 when it does not say.
	Copies int `json:"copies,omitempty"`
	// Names are the names the network asserts for the copy.
	Names []Name `json:"names,omitempty"`
	// Proof says how Names are bound to the copy; empty when there are no names.
	Proof Proof `json:"proof,omitempty"`
	// Pieces is what the network says of the copy's bytes piece by piece, where it has no
	// name for them as a whole; see Pieces. Proof says whose word it is, as for Names.
	Pieces *Pieces `json:"pieces,omitempty"`
	// Handoff, when set, labels the file Network.Handoff can make for this sighting,
	// for example "NZB file". Mention here if making it costs the user something.
	Handoff string `json:"handoff,omitempty"`
	// Memo is opaque to the core, at most MemoLimit bytes: it is stored with the copy and
	// handed back in File.Known and to Handoff, so a re-check need not search again. It
	// travels through the interface, so it never holds a secret, and a plugin must read
	// it as carefully as anything else that comes from outside.
	Memo string `json:"memo,omitempty"`
}

// MemoLimit is the most a Sighting.Memo may hold, in bytes. A longer memo is dropped.
const MemoLimit = 16 * 1024

// Pieces is a claim about a copy's bytes that no name of the whole file carries: the
// network cut the copy into pieces of one length and states the digest of each, as the
// description of a torrent does. Such a copy has a name, but one that is made from more
// than the bytes (the length of a piece, the name it was shared under), so that it agrees
// with none the file has. A plugin states the pieces as the network gave them and nothing
// else; strata holds them against the file's own bytes, where it can read them.
//
// The pieces cover the copy from its first byte to its last: Length bytes each, the last
// one what is left. A copy of which only a part can be described so (one file of several
// in a torrent, whose first and last piece hold bytes of its neighbours) states no Pieces.
// Where every piece agrees the copy is the file, as where a name of the whole agrees;
// where one differs it is other bytes; and where strata cannot read the file again, since
// it keeps none, the claim proves nothing and the conversation says why.
//
// The plugin never learns what came of it, and a sighting handed back in File.Known has
// no Pieces: a plugin that could ask "do these bytes have this digest?" and hear the
// answer could read the user's file through its questions.
type Pieces struct {
	// Scheme is the hash each piece is named by. "sha1" is the one strata holds a file
	// against; a claim under another proves nothing either way.
	Scheme string `json:"scheme"`
	// Length is how many bytes each piece holds but the last.
	Length int64 `json:"length"`
	// Digests are the raw digests of the pieces, one behind the other, in the order of
	// the bytes; at most PiecesLimit bytes.
	Digests []byte `json:"digests"`
}

// PiecesLimit is the most bytes of digests a Pieces holds. A claim beyond it is not looked
// at: the largest description of a torrent other programs take is no larger.
const PiecesLimit = 10 << 20
