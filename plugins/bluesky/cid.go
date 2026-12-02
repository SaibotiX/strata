package bluesky

import (
	"bytes"
	"encoding/base32"
	"encoding/hex"
	"strings"
)

// A blob's content id (CID) is the SHA-256 of its bytes in another dress. The specification
// of blobs allows one form only:
//
//	<1: CID version 1> <0x55: raw bytes> <0x12: sha2-256> <0x20: 32 bytes> <digest>
//
// written as text in lower-case base32 without padding, behind the letter "b" that names
// that base: 59 letters starting with "bafkrei". So the id follows from the file's SHA-256
// without the bytes, and the SHA-256 from the id.

// blobPrefix is what stands before the digest in the binary form of a blob's CID.
var blobPrefix = []byte{0x01, 0x55, 0x12, 0x20}

var base32Lower = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// cidOf returns the CID of the blob whose bytes have this SHA-256, given in hex.
func cidOf(sha256hex string) (string, bool) {
	digest, err := hex.DecodeString(sha256hex)
	if err != nil || len(digest) != 32 {
		return "", false
	}
	return "b" + base32Lower.EncodeToString(append(bytes.Clone(blobPrefix), digest...)), true
}

// digestOf returns the SHA-256, in lower-case hex, that a blob's CID holds. It reads the one
// form the specification allows and nothing else: an id in another base, of another version,
// codec or hash names bytes strata has no name of the same kind for.
func digestOf(cid string) (string, bool) {
	if len(cid) != 59 || cid[0] != 'b' {
		return "", false
	}
	raw, err := base32Lower.DecodeString(cid[1:])
	if err != nil || len(raw) != 36 || !bytes.HasPrefix(raw, blobPrefix) {
		return "", false
	}
	if "b"+base32Lower.EncodeToString(raw) != cid {
		return "", false // spare bits set: not the one spelling of this id
	}
	return hex.EncodeToString(raw[len(blobPrefix):]), true
}

// nobody is the CID of a blob nobody holds: no bytes have a SHA-256 of all zeros. A server
// that says it has this blob says so of everything.
var nobody, _ = cidOf(strings.Repeat("0", 64))

// locatorScheme starts the locator of a blob. The AT Protocol has no address for a blob:
// at: names records, and the address a blob is fetched from names the server, which changes
// when the account moves. The account's id never changes, so the plugin mints
//
//	bluesky:<the account's DID>/<the blob's CID>
//
// and finds the server anew at every survey.
const locatorScheme = "bluesky:"

// locator is the identity of the blob cid of the account did.
func locator(did, cid string) string { return locatorScheme + did + "/" + cid }

// readLocator returns the account and the blob a locator of this plugin names.
func readLocator(text string) (did, cid string, ok bool) {
	rest, own := strings.CutPrefix(text, locatorScheme)
	cut := strings.LastIndexByte(rest, '/')
	if !own || cut < 0 || len(text) > maxLink {
		return "", "", false
	}
	did, cid = rest[:cut], rest[cut+1:]
	if _, err := readDID(did); err != nil {
		return "", "", false
	}
	if _, blob := digestOf(cid); !blob {
		return "", "", false
	}
	return did, cid, true
}
