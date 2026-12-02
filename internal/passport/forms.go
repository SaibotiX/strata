package passport

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"
)

// Form is one way a network writes a name. A passport stores every name as the raw digest
// in lower-case hexadecimal; the forms are how that same name appears out in the world.
type Form struct {
	// Where says who writes the name this way.
	Where string `json:"where"`
	Text  string `json:"text"`
}

// Forms returns how the networks write the name of a file under one scheme. size and label
// are the file's; some forms carry them.
func Forms(scheme, value string, size int64, label string) []Form {
	raw, err := hex.DecodeString(value)
	if err != nil {
		return nil
	}
	b32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	b64 := base64.StdEncoding.EncodeToString(raw)
	switch scheme {
	case "sha256":
		// A CID version 1 over the raw bytes: version 1, codec raw (0x55), sha2-256 (0x12), 32 bytes.
		cid := "b" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).
			EncodeToString(append([]byte{0x01, 0x55, 0x12, 0x20}, raw...)))
		// On IPFS that id names the file stored as one block, and a block holds 2 MiB at
		// most (the Bitswap specification: implementations "MUST support sending and
		// receiving individual blocks of sizes less than or equal to 2MiB", and larger ones
		// are "not recommended"). A larger file has this id at Bluesky only.
		where := "Bluesky blob"
		if size <= ipfsBlock {
			where += ", IPFS one-block file"
		}
		return []Form{
			{"Web integrity attribute", "sha256-" + b64},
			{"HTTP digest field", "sha-256=:" + b64 + ":"},
			{"Hash link (RFC 6920)", "ni:///sha-256;" + base64.RawURLEncoding.EncodeToString(raw)},
			{where, cid},
		}
	case "sha512":
		return []Form{{"Web integrity attribute", "sha512-" + b64}, {"HTTP digest field", "sha-512=:" + b64 + ":"}}
	case "sha1":
		return []Form{{"Gnutella, magnet link", "urn:sha1:" + b32}}
	case "md5":
		return []Form{{"Magnet link", "urn:md5:" + value}}
	case "gitblob":
		return []Form{{"Software Heritage", "swh:1:cnt:" + value}}
	case "ed2k":
		return []Form{{"eMule link", "ed2k://|file|" + ed2kName(label) + "|" + strconv.FormatInt(size, 10) + "|" + strings.ToUpper(value) + "|/"}}
	case "aich":
		return []Form{{"eMule", b32}}
	case "tth":
		return []Form{{"Direct Connect, magnet link", "urn:tree:tiger:" + b32}}
	}
	return nil
}

// ipfsBlock is the largest block IPFS moves, in bytes.
const ipfsBlock = 2 << 20

// ed2kName makes a file name safe inside an ed2k link, whose fields are separated by bars.
func ed2kName(label string) string {
	if label == "" {
		label = "file"
	}
	return strings.NewReplacer("|", "%7C", " ", "%20").Replace(label)
}

// Magnet returns one magnet link that carries every name of the passport a magnet link can
// carry, with the size and the file name: a passport in a form other programs accept.
func Magnet(p Passport, label string) string {
	var b strings.Builder
	b.WriteString("magnet:?xl=" + strconv.FormatInt(p.Size, 10))
	if label != "" {
		b.WriteString("&dn=" + url.QueryEscape(label))
	}
	for _, scheme := range []string{"sha1", "tth", "ed2k", "aich", "md5"} {
		value := p.Name(scheme)
		raw, err := hex.DecodeString(value)
		if value == "" || err != nil {
			continue
		}
		b32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
		switch scheme {
		case "sha1":
			b.WriteString("&xt=urn:sha1:" + b32)
		case "tth":
			b.WriteString("&xt=urn:tree:tiger:" + b32)
		case "ed2k":
			b.WriteString("&xt=urn:ed2k:" + value)
		case "aich":
			b.WriteString("&xt=urn:aich:" + b32)
		case "md5":
			b.WriteString("&xt=urn:md5:" + value)
		}
	}
	return b.String()
}
