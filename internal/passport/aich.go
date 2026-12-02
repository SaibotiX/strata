package passport

import (
	"crypto/sha1"
	"encoding/hex"
	"hash"
)

// AICH is eMule's second file hash (Advanced Intelligent Corruption Handling): the root of
// a SHA-1 tree, carried in ed2k links as h= and in magnet links as urn:aich.
//
// The file is cut into the same 9,728,000-byte parts as for the eD2k hash and every part
// into blocks of 184,320 bytes. Blocks are the leaves of a tree per part, and the parts are
// the leaves of the tree above. A node covering n leaves gives its left child (n+1)/2 of
// them when the node is itself a left child (the root counts as one) and n/2 otherwise, so
// the shape of a part's own tree depends on where that part sits in the tree above.
var AICH Namer = scheme{"aich", "eMule AICH root", func(int64) Hasher {
	return &aichHasher{block: sha1.New()}
}}

const aichBlockSize = 184320

type aichNode = [sha1.Size]byte

type aichHasher struct {
	block       hash.Hash  // SHA-1 of the block being filled
	blockFilled int        // bytes in the block being filled
	partFilled  int        // bytes in the part being filled
	blocks      []aichNode // block hashes of the part being filled
	// parts holds, per completed part, its tree root computed as a left child and as a
	// right child: which one is needed is known only when the number of parts is.
	parts [][2]aichNode
}

func (h *aichHasher) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if h.partFilled == ed2kPartSize {
			h.closePart()
		}
		if h.blockFilled == aichBlockSize {
			h.closeBlock()
		}
		take := min(len(p), aichBlockSize-h.blockFilled, ed2kPartSize-h.partFilled)
		h.block.Write(p[:take])
		h.blockFilled += take
		h.partFilled += take
		p = p[take:]
	}
	return n, nil
}

func (h *aichHasher) closeBlock() {
	var node aichNode
	h.block.Sum(node[:0])
	h.blocks = append(h.blocks, node)
	h.block.Reset()
	h.blockFilled = 0
}

func (h *aichHasher) closePart() {
	if h.blockFilled > 0 {
		h.closeBlock()
	}
	h.parts = append(h.parts, [2]aichNode{h.partRoot(false), h.partRoot(true)})
	h.blocks = h.blocks[:0]
	h.partFilled = 0
}

// partRoot is the root of the block tree of the part being filled.
func (h *aichHasher) partRoot(left bool) aichNode {
	return aichTree(func(i int, _ bool) aichNode { return h.blocks[i] }, 0, len(h.blocks), left)
}

func (h *aichHasher) Name() string {
	// Work on a copy so that Name can be called without disturbing further writes.
	c := *h
	c.blocks = append([]aichNode(nil), h.blocks...)
	c.parts = append([][2]aichNode(nil), h.parts...)
	var root aichNode
	switch {
	case len(c.parts) == 0 && len(c.blocks) == 0:
		// At most one block: the name is the SHA-1 of the bytes themselves.
		c.block.Sum(root[:0])
	case len(c.parts) == 0:
		if c.blockFilled > 0 {
			var node aichNode
			c.block.Sum(node[:0])
			c.blocks = append(c.blocks, node)
		}
		root = c.partRoot(true)
	default:
		if c.partFilled > 0 {
			if c.blockFilled > 0 {
				var node aichNode
				c.block.Sum(node[:0])
				c.blocks = append(c.blocks, node)
			}
			c.parts = append(c.parts, [2]aichNode{c.partRoot(false), c.partRoot(true)})
		}
		root = aichTree(func(i int, left bool) aichNode {
			if left {
				return c.parts[i][1]
			}
			return c.parts[i][0]
		}, 0, len(c.parts), true)
	}
	return hex.EncodeToString(root[:])
}

// aichTree returns the hash of the node covering n leaves starting at leaf first. left says
// whether that node is a left child, which decides how it splits its leaves.
func aichTree(leaf func(i int, left bool) aichNode, first, n int, left bool) aichNode {
	if n == 1 {
		return leaf(first, left)
	}
	toLeft := n / 2
	if left {
		toLeft = (n + 1) / 2
	}
	l := aichTree(leaf, first, toLeft, true)
	r := aichTree(leaf, first+toLeft, n-toLeft, false)
	node := sha1.New()
	node.Write(l[:])
	node.Write(r[:])
	var out aichNode
	node.Sum(out[:0])
	return out
}
