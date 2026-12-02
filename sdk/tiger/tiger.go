// Package tiger implements the Tiger hash (1996) with its original padding
// and a 192-bit result. Direct Connect and Gnutella build their Tiger tree hash (TTH) on it,
// which is why strata's core needs it; and an ADC hub is told who a client is, and answered
// its question for a password, with a Tiger hash, which is why it lies beside the contract:
// a plugin may import it, in this repository or in one of its own. It only computes.
package tiger

import (
	"encoding/binary"
	"hash"
)

// Size is the length of a Tiger checksum in bytes.
const Size = 24

// BlockSize is the block size of Tiger in bytes.
const BlockSize = 64

type digest struct {
	a, b, c uint64
	x       [BlockSize]byte
	nx      int
	len     uint64
}

// New returns a new Tiger hash.
func New() hash.Hash {
	d := new(digest)
	d.Reset()
	return d
}

func (d *digest) Reset() {
	d.a, d.b, d.c = 0x0123456789abcdef, 0xfedcba9876543210, 0xf096a5b4c3b2e187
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
		d.block(d.x[:])
		d.nx = 0
	}
	if full := len(p) &^ (BlockSize - 1); full > 0 {
		d.block(p[:full])
		p = p[full:]
	}
	d.nx = copy(d.x[:], p)
	return n, nil
}

// Sum appends the checksum of everything written so far; the hash can keep being written to.
func (d *digest) Sum(in []byte) []byte {
	c := *d
	var pad [BlockSize + 8]byte
	pad[0] = 0x01 // Tiger pads with 0x01; the later "Tiger2" variant uses 0x80 and is not TTH.
	padLen := (55-c.nx+BlockSize)%BlockSize + 1
	binary.LittleEndian.PutUint64(pad[padLen:], c.len<<3)
	c.Write(pad[:padLen+8])
	var out [Size]byte
	binary.LittleEndian.PutUint64(out[0:], c.a)
	binary.LittleEndian.PutUint64(out[8:], c.b)
	binary.LittleEndian.PutUint64(out[16:], c.c)
	return append(in, out[:]...)
}

// round is one Tiger round: it mixes the message word x into the three registers.
func round(a, b, c *uint64, x, mul uint64) {
	*c ^= x
	v := *c
	*a -= sbox[0][byte(v)] ^ sbox[1][byte(v>>16)] ^ sbox[2][byte(v>>32)] ^ sbox[3][byte(v>>48)]
	*b += sbox[3][byte(v>>8)] ^ sbox[2][byte(v>>24)] ^ sbox[1][byte(v>>40)] ^ sbox[0][byte(v>>56)]
	*b *= mul
}

func pass(a, b, c *uint64, x *[8]uint64, mul uint64) {
	round(a, b, c, x[0], mul)
	round(b, c, a, x[1], mul)
	round(c, a, b, x[2], mul)
	round(a, b, c, x[3], mul)
	round(b, c, a, x[4], mul)
	round(c, a, b, x[5], mul)
	round(a, b, c, x[6], mul)
	round(b, c, a, x[7], mul)
}

func schedule(x *[8]uint64) {
	x[0] -= x[7] ^ 0xa5a5a5a5a5a5a5a5
	x[1] ^= x[0]
	x[2] += x[1]
	x[3] -= x[2] ^ (^x[1] << 19)
	x[4] ^= x[3]
	x[5] += x[4]
	x[6] -= x[5] ^ (^x[4] >> 23)
	x[7] ^= x[6]
	x[0] += x[7]
	x[1] -= x[0] ^ (^x[7] << 19)
	x[2] ^= x[1]
	x[3] += x[2]
	x[4] -= x[3] ^ (^x[2] >> 23)
	x[5] ^= x[4]
	x[6] += x[5]
	x[7] -= x[6] ^ 0x0123456789abcdef
}

// block digests whole 64-byte blocks.
func (d *digest) block(p []byte) {
	sboxOnce.Do(makeSboxes)
	var x [8]uint64
	for ; len(p) >= BlockSize; p = p[BlockSize:] {
		for i := range x {
			x[i] = binary.LittleEndian.Uint64(p[8*i:])
		}
		compress(&d.a, &d.b, &d.c, &x)
	}
}

// compress mixes one block of eight words into the registers: three passes with a key
// schedule between them, then the feed-forward that makes the step one-way. It uses the
// S-boxes as they are at the time of the call, which is how the S-boxes themselves are made.
func compress(a, b, c *uint64, x *[8]uint64) {
	aa, bb, cc := *a, *b, *c
	pass(a, b, c, x, 5)
	schedule(x)
	pass(c, a, b, x, 7)
	schedule(x)
	pass(b, c, a, x, 9)
	*a ^= aa
	*b -= bb
	*c += cc
}
