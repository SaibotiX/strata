package tiger

import (
	"encoding/binary"
	"sync"
)

// sbox holds Tiger's four S-boxes. They are not stored: Tiger defines them as the output of
// a short procedure that shuffles the bytes of an identity table, steered by Tiger's own
// compression of the seed below. makeSboxes is that procedure.
var (
	sbox     [4][256]uint64
	sboxOnce sync.Once
)

// sboxSeed is the S-box generation seed defined by the Tiger specification. It must stay
// byte for byte as it is: the S-boxes, and so every Tiger hash, follow from it.
const sboxSeed = "Tiger - A Fast New Hash Function, by Ross Anderson and Eli Biham"

const sboxPasses = 5

func makeSboxes() {
	// Every byte of entry i starts as i: each of the eight byte columns of each box is the
	// identity permutation, and stays a permutation because bytes are only ever swapped
	// within a column.
	for t := range sbox {
		for i := range sbox[t] {
			sbox[t][i] = uint64(i) * 0x0101010101010101
		}
	}
	var seed [8]uint64
	for i := range seed {
		seed[i] = binary.LittleEndian.Uint64([]byte(sboxSeed)[8*i:])
	}
	state := [3]uint64{0x0123456789abcdef, 0xfedcba9876543210, 0xf096a5b4c3b2e187}
	word := 2 // which word of state steers the next swaps; a new state every third box
	for pass := 0; pass < sboxPasses; pass++ {
		for i := 0; i < 256; i++ {
			for t := range sbox {
				word++
				if word == 3 {
					word = 0
					x := seed
					compress(&state[0], &state[1], &state[2], &x)
				}
				for col := 0; col < 8; col++ {
					shift := uint(8 * col)
					j := byte(state[word] >> shift)
					a, b := sbox[t][i], sbox[t][j]
					mask := uint64(0xff) << shift
					sbox[t][i] = a&^mask | b&mask
					sbox[t][j] = b&^mask | a&mask
				}
			}
		}
	}
}
