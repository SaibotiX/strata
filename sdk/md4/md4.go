// Package md4 implements the MD4 hash of RFC 1320. MD4 is broken as a cryptographic hash and
// is here only because the eD2k network names files with it, which is why strata's core needs
// it; and Kad, the table of nodes of that network, finds a word by the MD4 of it, which is
// why it lies beside the contract: a plugin may import it, in this repository or in one of
// its own. It only computes.
package md4

import (
	"encoding/binary"
	"hash"
	"math/bits"
)

// Size is the length of an MD4 checksum in bytes.
const Size = 16

// BlockSize is the block size of MD4 in bytes.
const BlockSize = 64

type digest struct {
	s   [4]uint32
	x   [BlockSize]byte
	nx  int
	len uint64
}

// New returns a new MD4 hash.
func New() hash.Hash {
	d := new(digest)
	d.Reset()
	return d
}

func (d *digest) Reset() {
	d.s = [4]uint32{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476}
	d.nx = 0
	d.len = 0
}

func (d *digest) Size() int      { return Size }
func (d *digest) BlockSize() int { return BlockSize }

func (d *digest) Write(p []byte) (int, error) {
	n := len(p)
	d.len += uint64(n)
	if d.nx > 0 {
		c := copy(d.x[d.nx:], p)
		d.nx += c
		p = p[c:]
		if d.nx < BlockSize {
			return n, nil
		}
		block(&d.s, d.x[:])
		d.nx = 0
	}
	if full := len(p) &^ (BlockSize - 1); full > 0 {
		block(&d.s, p[:full])
		p = p[full:]
	}
	d.nx = copy(d.x[:], p)
	return n, nil
}

// Sum appends the checksum of everything written so far; the hash can keep being written to.
func (d *digest) Sum(in []byte) []byte {
	c := *d
	var pad [BlockSize + 8]byte
	pad[0] = 0x80
	padLen := (55-c.nx+BlockSize)%BlockSize + 1
	binary.LittleEndian.PutUint64(pad[padLen:], c.len<<3)
	c.Write(pad[:padLen+8])
	var out [Size]byte
	for i, v := range c.s {
		binary.LittleEndian.PutUint32(out[4*i:], v)
	}
	return append(in, out[:]...)
}

var (
	shift1 = [4]int{3, 7, 11, 19}
	shift2 = [4]int{3, 5, 9, 13}
	shift3 = [4]int{3, 9, 11, 15}
	order2 = [16]int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}
	order3 = [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
)

// block digests whole 64-byte blocks. After every step the registers rotate, so each step
// is written as "update a from b, c, d" exactly as RFC 1320 section 3.4 lists them.
func block(s *[4]uint32, p []byte) {
	a, b, c, d := s[0], s[1], s[2], s[3]
	var x [16]uint32
	for ; len(p) >= BlockSize; p = p[BlockSize:] {
		for i := range x {
			x[i] = binary.LittleEndian.Uint32(p[4*i:])
		}
		aa, bb, cc, dd := a, b, c, d
		for i := 0; i < 16; i++ {
			a = bits.RotateLeft32(a+(b&c|^b&d)+x[i], shift1[i%4])
			a, b, c, d = d, a, b, c
		}
		for i := 0; i < 16; i++ {
			a = bits.RotateLeft32(a+(b&c|b&d|c&d)+x[order2[i]]+0x5a827999, shift2[i%4])
			a, b, c, d = d, a, b, c
		}
		for i := 0; i < 16; i++ {
			a = bits.RotateLeft32(a+(b^c^d)+x[order3[i]]+0x6ed9eba1, shift3[i%4])
			a, b, c, d = d, a, b, c
		}
		a, b, c, d = a+aa, b+bb, c+cc, d+dd
	}
	s[0], s[1], s[2], s[3] = a, b, c, d
}
