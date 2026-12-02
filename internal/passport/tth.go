package passport

import (
	"encoding/hex"
	"hash"

	"github.com/SaibotiX/strata/sdk/tiger"
)

// TTH is the Tiger tree hash (THEX): the name Direct Connect and Gnutella use, written in
// magnet links as urn:tree:tiger.
//
// Leaves are 1,024-byte blocks hashed as Tiger(0x00 || block); inner nodes are
// Tiger(0x01 || left || right); a node without a sibling moves up unchanged. The empty
// file is one empty leaf.
var TTH Namer = scheme{"tth", "Tiger tree hash", func(int64) Hasher {
	h := &tthHasher{leaf: tiger.New()}
	h.leaf.Write([]byte{0x00})
	return h
}}

const tthLeafSize = 1024

type tthNode = [tiger.Size]byte

type tthHasher struct {
	leaf   hash.Hash // Tiger of the leaf being filled, already holding the 0x00 prefix
	filled int       // bytes in the leaf being filled
	leaves uint64    // completed leaves
	// stack holds the roots of complete subtrees, largest first: one per set bit of leaves.
	stack []tthNode
}

func (h *tthHasher) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if h.filled == tthLeafSize {
			h.closeLeaf()
		}
		take := min(len(p), tthLeafSize-h.filled)
		h.leaf.Write(p[:take])
		h.filled += take
		p = p[take:]
	}
	return n, nil
}

func (h *tthHasher) closeLeaf() {
	var node tthNode
	h.leaf.Sum(node[:0])
	h.stack = append(h.stack, node)
	h.leaves++
	// Every trailing zero bit of the leaf count is a pair of equal subtrees to join.
	for k := h.leaves; k&1 == 0; k >>= 1 {
		top := len(h.stack) - 1
		h.stack[top-1] = tthJoin(h.stack[top-1], h.stack[top])
		h.stack = h.stack[:top]
	}
	h.leaf.Reset()
	h.leaf.Write([]byte{0x00})
	h.filled = 0
}

func (h *tthHasher) Name() string {
	stack := append([]tthNode(nil), h.stack...)
	if h.filled > 0 || h.leaves == 0 {
		var node tthNode
		h.leaf.Sum(node[:0])
		stack = append(stack, node)
	}
	root := stack[len(stack)-1]
	for i := len(stack) - 2; i >= 0; i-- {
		root = tthJoin(stack[i], root)
	}
	return hex.EncodeToString(root[:])
}

func tthJoin(left, right tthNode) tthNode {
	node := tiger.New()
	node.Write([]byte{0x01})
	node.Write(left[:])
	node.Write(right[:])
	var out tthNode
	node.Sum(out[:0])
	return out
}
