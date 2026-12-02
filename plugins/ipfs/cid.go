package ipfs

import (
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

// A content id (CID) names one block of data by its hash. Its binary form is defined in the
// CID specification of multiformats:
//
//	version 1:  <1> <codec> <multihash>, each number an unsigned varint
//	multihash:  <hash function> <digest length> <digest>
//	version 0:  a bare sha2-256 multihash, codec dag-pb implied
//
// As text, version 1 starts with one letter that names the base the rest is written in
// (multibase); version 0 is always 46 letters of base58btc starting with "Qm".
//
// strata writes every CID one way, version 1 in lower-case base32: the form the routing
// specification asks clients to send, and the form that fits where a host name goes.
type cid struct {
	codec  uint64 // how the block is read: raw bytes, or a node that links to others
	hash   uint64 // the hash function of the multihash
	digest []byte
}

// Codes of the multicodec table that this plugin tells apart.
const (
	codecRaw   = 0x55 // the block is the bytes themselves
	codecDagPB = 0x70 // a node of a file tree: what a CID of version 0 always names
	codecKey   = 0x72 // a public key: an IPNS name or a peer, not content
	hashPlain  = 0x00 // "identity": the digest is the content itself
	hashSHA256 = 0x12
)

// Limits on what a link may hold. No hash in use is shorter than 20 bytes or longer than
// 64, and no CID longer than a few hundred letters: beyond that an input is a mistake or an
// attack on the arithmetic that reads it.
const (
	minDigest, maxDigest = 20, 64
	maxCIDText           = 256
	maxLinkPath          = 1024
)

// rawCID returns the one CID that follows from a SHA-256 alone: version 1, codec raw. It
// names the bytes when they are stored as a single block.
func rawCID(sha256hex string) (cid, bool) {
	digest, err := hex.DecodeString(sha256hex)
	if err != nil || len(digest) != 32 {
		return cid{}, false
	}
	return cid{codec: codecRaw, hash: hashSHA256, digest: digest}, true
}

var base32Lower = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// multihash writes the hash of the CID as a multihash: all a CID of version 0 is.
func (c cid) multihash() []byte {
	raw := binary.AppendUvarint(nil, c.hash)
	raw = binary.AppendUvarint(raw, uint64(len(c.digest)))
	return append(raw, c.digest...)
}

// bytes writes the CID as version 1 in binary. In hex that is its value as a name of the
// scheme "cid": one value for an id however it is spelled, Qm… or bafy….
func (c cid) bytes() []byte {
	return append(binary.AppendUvarint([]byte{1}, c.codec), c.multihash()...)
}

// String writes the CID as version 1 in lower-case base32.
func (c cid) String() string { return "b" + base32Lower.EncodeToString(c.bytes()) }

// names is what the CID asserts for the content it names: itself, and the SHA-256 of the
// bytes where it is a raw block hashed with sha2-256. Any other CID hashes a wrapping.
func (c cid) names() []sdk.Name {
	names := []sdk.Name{sdk.NameFromBytes("cid", c.bytes())}
	if c.codec == codecRaw && c.hash == hashSHA256 {
		names = append(names, sdk.NameFromBytes("sha256", c.digest))
	}
	return names
}

// namedCID reads the CID in a name of the scheme "cid". Such a name comes from outside
// like a link does: it is read as carefully.
func namedCID(name sdk.Name) (cid, error) {
	raw, err := name.Bytes()
	if err != nil {
		return cid{}, errors.New("it is not written in hexadecimal")
	}
	return decodeCID(raw)
}

const (
	base36Digits = "0123456789abcdefghijklmnopqrstuvwxyz"
	base58Digits = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

// parseCID reads a CID from text: version 0, and version 1 in base32, base36, base16 (each
// in either case) or base58btc. The error says to a person why a text was not read.
func parseCID(text string) (cid, error) {
	if text == "" {
		return cid{}, errors.New("it names no content id")
	}
	if len(text) > maxCIDText {
		return cid{}, errors.New("its content id is longer than any real one")
	}
	if len(text) == 46 && strings.HasPrefix(text, "Qm") {
		raw, ok := fromDigits(text, base58Digits)
		if !ok || len(raw) != 34 || raw[0] != hashSHA256 || raw[1] != 32 {
			return cid{}, errors.New("its content id looks like the old form (Qm…) but is not one")
		}
		return cid{codec: codecDagPB, hash: hashSHA256, digest: raw[2:]}, nil
	}
	var raw []byte
	ok := false
	switch body := text[1:]; text[0] {
	case 'b', 'B':
		var err error
		raw, err = base32Lower.DecodeString(strings.ToLower(body))
		ok = err == nil
	case 'f', 'F':
		var err error
		raw, err = hex.DecodeString(body)
		ok = err == nil
	case 'k', 'K':
		raw, ok = fromDigits(strings.ToLower(body), base36Digits)
	case 'z':
		raw, ok = fromDigits(body, base58Digits)
	case 'm', 'M', 'u', 'U':
		return cid{}, errors.New("its content id is written in base64, which strata does not read: write it in base32 (bafy… or bafk…)")
	default:
		return cid{}, errors.New("its content id is in no form strata reads (Qm…, or base32, base36, base16 or base58)")
	}
	if !ok {
		return cid{}, errors.New("its content id is damaged: it holds letters its own alphabet does not have")
	}
	return decodeCID(raw)
}

// decodeCID reads the binary form of a CID of version 1.
func decodeCID(raw []byte) (cid, error) {
	damaged := errors.New("its content id is damaged or cut short")
	var fields [4]uint64 // version, codec, hash function, digest length
	for i := range fields {
		value, n := uvarint(raw)
		if n == 0 {
			return cid{}, damaged
		}
		fields[i], raw = value, raw[n:]
	}
	version, codec, hash, length := fields[0], fields[1], fields[2], fields[3]
	switch {
	case version != 1:
		return cid{}, fmt.Errorf("its content id is of version %d, which does not exist", version)
	case length != uint64(len(raw)):
		return cid{}, damaged
	case codec == codecKey:
		return cid{}, errors.New("it names a key (an IPNS name or a peer), not content")
	case hash == hashPlain:
		return cid{}, errors.New("it carries its content in the id itself: nobody has to hold it")
	case len(raw) < minDigest || len(raw) > maxDigest, hash == hashSHA256 && len(raw) != 32:
		return cid{}, errors.New("its content id holds a hash of a length no hash has")
	}
	return cid{codec: codec, hash: hash, digest: raw}, nil
}

// uvarint reads an unsigned varint as multiformats defines it: at most nine bytes, and
// never longer than the number needs. It returns the number of bytes read, 0 for none.
func uvarint(b []byte) (value uint64, n int) {
	for i, c := range b {
		if i == 9 {
			return 0, 0
		}
		value |= uint64(c&0x7f) << (7 * i)
		if c < 0x80 {
			if c == 0 && i > 0 {
				return 0, 0 // padded with a zero: not the shortest form
			}
			return value, i + 1
		}
	}
	return 0, 0
}

// fromDigits reads a number written with the given digits, most significant first, as
// bytes. Every leading zero digit stands for one zero byte, as base58btc and base36 have it.
func fromDigits(text, digits string) ([]byte, bool) {
	zeros := 0
	for zeros < len(text) && text[zeros] == digits[0] {
		zeros++
	}
	base, number := big.NewInt(int64(len(digits))), new(big.Int)
	for i := zeros; i < len(text); i++ {
		digit := strings.IndexByte(digits, text[i])
		if digit < 0 {
			return nil, false
		}
		number.Mul(number, base).Add(number, big.NewInt(int64(digit)))
	}
	return append(make([]byte, zeros), number.Bytes()...), true
}

// toDigits writes bytes as a number with the given digits, most significant first: what
// fromDigits reads.
func toDigits(raw []byte, digits string) string {
	zeros := 0
	for zeros < len(raw) && raw[zeros] == 0 {
		zeros++
	}
	base, number, digit := big.NewInt(int64(len(digits))), new(big.Int).SetBytes(raw), new(big.Int)
	var text []byte
	for number.Sign() > 0 {
		number.QuoRem(number, base, digit)
		text = append(text, digits[digit.Int64()])
	}
	for range zeros {
		text = append(text, digits[0])
	}
	slices.Reverse(text)
	return string(text)
}

// A link is "ipfs://<cid>[/<path>]". The CID stands where a host name would, so browsers
// lower its case: that is why base32 and base36 are read in either case. The path names
// something inside the tree the CID is the root of.
//
// content is what a link, or a locator this plugin made, leads to.
type content struct {
	id   cid
	path string // "" or "/a/b": as written, without empty parts
}

// locator is the one spelling strata keeps for the content: the identity of a copy.
func (c content) locator() string { return "ipfs://" + c.id.String() + c.path }

// parseLink reads an ipfs: link. What follows "?" or "#" asks for a view of the content
// (a file name, a format) and names no other bytes: it is left out.
func parseLink(link string) (content, error) {
	const scheme = "ipfs://"
	if len(link) < len(scheme) || !strings.EqualFold(link[:len(scheme)], scheme) {
		return content{}, errors.New("it is not of the form ipfs://<content id>")
	}
	rest := link[len(scheme):]
	if cut := strings.IndexAny(rest, "?#"); cut >= 0 {
		rest = rest[:cut]
	}
	name, path, _ := strings.Cut(rest, "/")
	id, err := parseCID(name)
	if err != nil {
		return content{}, err
	}
	if len(path) > maxLinkPath || !utf8.ValidString(path) {
		return content{}, errors.New("the path after its content id is too long or is not text")
	}
	c := content{id: id}
	for part := range strings.SplitSeq(path, "/") {
		if part != "" {
			c.path += "/" + part
		}
	}
	return c, nil
}

// shown renders a link, or a locator that is none of this plugin's, for a trace: its
// start, which is all a person needs to tell which one is meant, and never a path or
// parameters, which the user may not want repeated.
func shown(link string) string {
	const most = 80
	cut := false
	if end := strings.IndexAny(link, "?#"); end >= 0 {
		link, cut = link[:end], true
	}
	name := strings.Index(link, "://") + len("://")
	if name < len("://") {
		name = 0
	}
	if slash := strings.IndexByte(link[name:], '/'); slash >= 0 && name+slash+1 < len(link) {
		link, cut = link[:name+slash+1], true
	}
	if len(link) > most {
		link, cut = link[:most], true
	}
	if link = strings.ToValidUTF8(link, ""); cut {
		link += "…"
	}
	return link
}
