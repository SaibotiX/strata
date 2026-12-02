package bittorrent

import (
	"crypto/sha1"
	"math"
	"math/bits"
	"net/netip"
)

// bloom is one Bloom filter of BEP 33: 2048 bits, into which a node of the DHT puts the
// address of everybody who announced a torrent to it, two bits for each ("m = 256*8", "k =
// 2"). A node asked with "scrape" answers with two of them: "BFsd" for those who announced
// as seeds, "BFpe" for the others. The filters of several nodes are joined bit by bit, and
// the number of addresses in a filter is estimated from the bits still unset: nodes near a
// torrent each hold a part of its announcements, and the same address at two of them sets
// the same two bits.
//
// What the number is worth: "seed" is the announcer's own word (BEP 33: "If the requesting
// node is seeding the torrent it announces then it must add a "seed"=1"), each node checked
// the announcer's address and nothing else (BEP 5), and the BEP itself calls a count made
// of such scattered announcements "very noisy".
type bloom [bloomBits / 8]byte

const bloomBits = 256 * 8

// readBloom reads a filter out of an answer: exactly 256 bytes, or it is none (BEP 33:
// "Each field must be 256 bytes in size").
func readBloom(field string) *bloom {
	if len(field) != len(bloom{}) {
		return nil
	}
	b := new(bloom)
	copy(b[:], field)
	return b
}

// join adds what another filter holds.
func (b *bloom) join(other *bloom) {
	for i := range b {
		b[i] |= other[i]
	}
}

// estimate returns how many addresses the filter holds, by the BEP's formula:
//
//	c = min(m-1, countZeroBits(bloom))
//	size = log(c / m) / (k * log(1 - 1/m))
//
// with two changes at its ends. An empty filter holds nobody: the formula as written
// gives a half for it. And a filter without an unset bit, for which the formula has no
// number, counts as one with a single bit left: 7806, beyond the 6000 a node keeps
// ("Nodes should try to keep max(seeds,peers) below 6000").
func (b *bloom) estimate() int {
	zero := 0
	for _, octet := range b {
		zero += bits.OnesCount8(^octet)
	}
	if zero == bloomBits {
		return 0
	}
	c := float64(min(max(zero, 1), bloomBits-1))
	const m, k = float64(bloomBits), 2.0
	return max(1, int(math.Round(math.Log(c/m)/(k*math.Log(1-1/m)))))
}

// has reports whether an address may be among those the filter holds: its two bits are
// set, the ones the BEP's insertIP sets ("index1 = hash[0] | hash[1] << 8", "index2 =
// hash[2] | hash[3] << 8", each "%= m", of the SHA-1 of the address).
func (b *bloom) has(addr netip.Addr) bool {
	hash := sha1.Sum(addr.AsSlice())
	for _, index := range [2]int{int(hash[0]) | int(hash[1])<<8, int(hash[2]) | int(hash[3])<<8} {
		if index %= bloomBits; b[index/8]&(1<<(index%8)) == 0 {
			return false
		}
	}
	return true
}
