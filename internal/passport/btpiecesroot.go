package passport

import (
	"crypto/sha256"
	"encoding/hex"
	"hash"
)

// BTPiecesRoot is the "pieces root" BitTorrent v2 (BEP 52) stores for every file of a
// torrent: unlike a torrent's infohash it depends on the file's bytes alone.
//
// Leaves are the SHA-256 of 16 KiB blocks. The tree is binary and balanced: leaves beyond
// the end of the file are 32 zero bytes, up to the next power of two. An empty file has no
// pieces root.
var BTPiecesRoot Namer = scheme{"btpiecesroot", "BitTorrent v2 pieces root", func(int64) Hasher {
	return &btHasher{leaf: sha256.New()}
}}

const btBlockSize = 16 * 1024

type btNode = [sha256.Size]byte

type btHasher struct {
	leaf   hash.Hash // SHA-256 of the block being filled
	filled int       // bytes in the block being filled
	leaves uint64    // completed blocks
	// stack holds the roots of complete subtrees, largest first: one per set bit of leaves.
	stack []btNode
}

func (h *btHasher) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if h.filled == btBlockSize {
			h.closeLeaf()
		}
		take := min(len(p), btBlockSize-h.filled)
		h.leaf.Write(p[:take])
		h.filled += take
		p = p[take:]
	}
	return n, nil
}

func (h *btHasher) closeLeaf() {
	var node btNode
	h.leaf.Sum(node[:0])
	h.stack, h.leaves = btPush(h.stack, h.leaves, node)
	h.leaf.Reset()
	h.filled = 0
}

// btPush adds one leaf to the stack of complete subtrees and joins subtrees of equal size:
// every trailing zero bit of the new leaf count is one such pair.
func btPush(stack []btNode, leaves uint64, leaf btNode) ([]btNode, uint64) {
	stack = append(stack, leaf)
	leaves++
	for k := leaves; k&1 == 0; k >>= 1 {
		top := len(stack) - 1
		stack[top-1] = btJoin(stack[top-1], stack[top])
		stack = stack[:top]
	}
	return stack, leaves
}

func (h *btHasher) Name() string {
	stack := append([]btNode(nil), h.stack...)
	leaves := h.leaves
	if h.filled > 0 {
		var node btNode
		h.leaf.Sum(node[:0])
		stack, leaves = btPush(stack, leaves, node)
	}
	if leaves == 0 {
		return ""
	}
	// Fold the subtrees from the smallest up. The subtrees are the set bits of the leaf
	// count, lowest bit on top of the stack. At bit b the folded root must be b levels high
	// to meet the subtree of that bit, so whenever it is alone at a level it is paired with
	// an all-zero subtree of the same height.
	var root btNode
	started := false
	zero := btNode{} // root of the all-zero subtree at the current level
	top := len(stack) - 1
	for bit := 0; leaves>>bit != 0; bit++ {
		set := leaves>>bit&1 == 1
		switch {
		case set && started:
			root = btJoin(stack[top], root)
			top--
		case set:
			root = stack[top]
			top--
			started = true
			if leaves>>(bit+1) != 0 {
				root = btJoin(root, zero)
			}
		case started:
			root = btJoin(root, zero)
		}
		zero = btJoin(zero, zero)
	}
	return hex.EncodeToString(root[:])
}

func btJoin(left, right btNode) btNode {
	node := sha256.New()
	node.Write(left[:])
	node.Write(right[:])
	var out btNode
	node.Sum(out[:0])
	return out
}
