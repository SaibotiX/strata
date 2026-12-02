package web

import (
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"slices"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// digestSizes lists the schemes a web server can assert, with the length of each digest in
// bytes. Each is reported under the passport's scheme of the same name.
var digestSizes = map[string]int{"sha256": 32, "sha512": 64, "sha1": 20, "md5": 16}

// algorithms maps the algorithm keys of HTTP digest fields to strata's schemes: those of
// RFC 9530 section 7.2 and of the registry of RFC 3230 before it, in lower case. Keys of
// checksums strata does not compute (crc32c, adler, unixsum, unixcksum) are left out.
var algorithms = map[string]string{"sha-256": "sha256", "sha-512": "sha512", "sha": "sha1", "md5": "md5"}

// plainFields are header fields that hold one digest of the whole file and nothing else.
// All but x-checksum-sha256 are sent by storage services; that one is read by
// the convention its two neighbours follow.
var plainFields = []struct{ field, scheme string }{
	{"x-ms-blob-content-md5", "md5"}, // blob storage
	{"x-checksum-sha256", "sha256"},  // artifact repositories
	{"x-checksum-sha1", "sha1"},      // artifact repositories
	{"x-checksum-md5", "md5"},        // artifact repositories
}

// asserted returns the names an answer's header fields claim for the whole, uncoded file.
// partial says the answer carries only a part of it (206), which changes what Content-MD5
// covers. A server that contradicts itself is reported with both values; the core then
// sees that one of them disagrees.
func asserted(h sdk.Header, partial bool) []sdk.Name {
	var names []sdk.Name
	add := func(scheme, text string) {
		if name, ok := digest(scheme, text); ok && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	// Repr-Digest (RFC 9530 section 3) is a dictionary of byte sequences, key=:base64:.
	// Content-Digest is not read: in answer to HEAD it covers the empty content.
	for _, member := range members(h, "repr-digest") {
		key, value := algorithm(member)
		value, _, _ = strings.Cut(value, ";") // parameters
		if value = strings.TrimSpace(value); len(value) >= 2 && value[0] == ':' && value[len(value)-1] == ':' {
			add(key, value[1:len(value)-1])
		}
	}
	// Digest (RFC 3230 section 4.3.2) is a list of algorithm=digest, as is the X-Goog-Hash
	// field of a cloud storage service.
	for _, field := range []string{"digest", "x-goog-hash"} {
		for _, member := range members(h, field) {
			add(algorithm(member))
		}
	}
	// Content-MD5 (RFC 1864) covers the content of the message, so the whole file only
	// when the whole file would be sent.
	if !partial {
		add("md5", h.Get("content-md5"))
	}
	for _, f := range plainFields {
		add(f.scheme, h.Get(f.field))
	}
	// Wikimedia's file store names the SHA-1 of an upload in base 36.
	if text := h.Get("x-object-meta-sha1base36"); text != "" && len(text) <= 40 {
		if value, ok := new(big.Int).SetString(text, 36); ok && value.Sign() >= 0 && value.BitLen() <= 160 {
			add("sha1", hex.EncodeToString(value.FillBytes(make([]byte, 20))))
		}
	}
	return names
}

// members returns the comma-separated members of every line of a list-valued field.
func members(h sdk.Header, field string) []string {
	var all []string
	for _, line := range h[field] {
		all = append(all, strings.Split(line, ",")...)
	}
	return all
}

// algorithm splits one algorithm=digest member into strata's scheme and the digest text.
// The scheme is empty for an algorithm strata does not know.
func algorithm(member string) (scheme, text string) {
	key, text, _ := strings.Cut(member, "=")
	return algorithms[strings.ToLower(strings.TrimSpace(key))], text
}

// digest decodes one digest as a header field carries it. The RFCs say base64, but RFC 3230
// let every algorithm choose its form and servers sent hexadecimal too, even hexadecimal
// inside base64, as the examples of RFC 6249 do. The text is read whichever way gives the
// length the scheme has; anything else is not a digest and is dropped.
func digest(scheme, text string) (sdk.Name, bool) {
	size, known := digestSizes[scheme]
	text = strings.TrimSpace(text)
	if !known || text == "" || len(text) > 4*size {
		return sdk.Name{}, false
	}
	if raw, err := hex.DecodeString(text); err == nil && len(raw) == size {
		return sdk.NameFromBytes(scheme, raw), true
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(text, "="))
	if err != nil {
		return sdk.Name{}, false
	}
	if inner, err := hex.DecodeString(string(raw)); err == nil && len(inner) == size {
		raw = inner
	}
	if len(raw) != size {
		return sdk.Name{}, false
	}
	return sdk.NameFromBytes(scheme, raw), true
}

// isHex reports whether text is a digest of size bytes in lower-case hexadecimal, the form
// every name has in strata. It guards what is put into request addresses.
func isHex(text string, size int) bool {
	if len(text) != 2*size {
		return false
	}
	for i := 0; i < len(text); i++ {
		if c := text[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
