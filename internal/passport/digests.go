package passport

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"hash/crc32"
)

// The plain digests: one hash over the whole file, written as lower-case hexadecimal.
var (
	// SHA256 is the name used by the web (digest headers, SRI, Software Heritage), Blossom
	// and, wrapped in a CID, IPFS. It is also the identity of a file inside strata.
	SHA256 Namer = scheme{"sha256", "SHA-256", func(int64) Hasher { return hexDigest{sha256.New()} }}
	// SHA512 is the other digest HTTP and subresource integrity use; servers may offer
	// it alone.
	SHA512 Namer = scheme{"sha512", "SHA-512", func(int64) Hasher { return hexDigest{sha512.New()} }}
	// SHA1 is the name used by Gnutella (urn:sha1) and the Internet Archive.
	SHA1 Namer = scheme{"sha1", "SHA-1", func(int64) Hasher { return hexDigest{sha1.New()} }}
	// MD5 is the name used by PAR2 sets on Usenet, HTTP Content-MD5 and many mirrors.
	MD5 Namer = scheme{"md5", "MD5", func(int64) Hasher { return hexDigest{md5.New()} }}
	// CRC32 is the checksum yEnc carries on Usenet and that archives list per file.
	CRC32 Namer = scheme{"crc32", "CRC-32", func(int64) Hasher { return &crcDigest{crc32.NewIEEE()} }}
	// GitBlob is the id git gives these bytes as a blob; Software Heritage's content
	// identifier (swh:1:cnt:...) is the same value.
	GitBlob Namer = scheme{"gitblob", "git blob id", func(size int64) Hasher {
		h := sha1.New()
		fmt.Fprintf(h, "blob %d\x00", size)
		return hexDigest{h}
	}}
)

type hexDigest struct{ hash.Hash }

func (d hexDigest) Name() string { return hex.EncodeToString(d.Sum(nil)) }

type crcDigest struct{ hash.Hash32 }

func (d *crcDigest) Name() string { return fmt.Sprintf("%08x", d.Sum32()) }
