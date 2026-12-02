package ipfs

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"

	"github.com/SaibotiX/strata/sdk"
)

// A file on IPFS is a tree of blocks (UnixFS, and
// dag-pb in the IPLD specifications). Its bytes are cut into chunks, each chunk is a leaf, and
// nodes of links join the leaves under one root, whose content id names the file. So the id
// follows from the bytes and from four settings, which IPIP-499 calls a profile:
// how long a chunk is, how many links a node
// takes, whether a leaf is the chunk itself or wraps it, and the version of the content
// ids. The blocks, as kubo writes them:
//
//	leaf, raw      the chunk and nothing else                                  codec raw
//	leaf, wrapped  PBNode{Data: UnixFS{Type: File, Data: chunk, filesize}}     codec dag-pb
//	node           PBNode{Links: {Hash, Name: "", Tsize}.., Data: UnixFS{Type: File,
//	               filesize, blocksizes..}}, the links written first           codec dag-pb
//
// Hash is the content id of the block below, Tsize the bytes of that block and of every
// block below it, blocksizes the bytes of the file below each link. The tree is balanced: every leaf is
// equally far from the root. A node is filled with links from the left; when the root is
// full, a new root takes it as its first link. A file of one chunk is its leaf alone, the
// empty file one empty leaf.
//
// Only chunks of a fixed length are named here. A chunker that cuts by content (rabin,
// buzhash) and the trickle layout are nobody's default, and their trees are not built.
type layout struct {
	chunk int64 // the bytes of the file in one leaf; the last leaf may have fewer
	links int   // the most links in one node
	raw   bool  // a leaf is the chunk itself; otherwise a node of its own wraps it
	v0    bool  // a link names its block by a content id of version 0, a bare multihash
}

// The profiles strata names a file under: the settings of the usual ways to add a file.
// An id is for good, and so is what it computes: other
// settings are another profile with another id.
const (
	// profileV0 is IPIP-499's "unixfs-v0-2015": what kubo gives with untouched settings.
	profileV0 = "unixfs-v0-2015"
	// profileV1 is IPIP-499's "unixfs-v1-2025".
	profileV1 = "unixfs-v1-2025"
	// profileV1Small is no profile of kubo's or of IPIP-499, and its id is strata's own:
	// what "ipfs add --cid-version=1" gives on untouched settings, the chunks and links of
	// unixfs-v0-2015 with raw leaves and content ids of version 1. The pinning service
	// Pinata adds a file so unless told otherwise (docs.pinata.cloud, "Uploading Files",
	// "CID Version": "v1 (default)").
	profileV1Small = "unixfs-v1-256k"
)

var layouts = map[string]layout{
	profileV0:      {chunk: 256 << 10, links: 174, v0: true},
	profileV1:      {chunk: 1 << 20, links: 1024, raw: true},
	profileV1Small: {chunk: 256 << 10, links: 174, raw: true},
}

// namers are the namers of this plugin, one for each profile.
var namers = []sdk.Namer{
	layouts[profileV0].namer(profileV0, "IPFS content id, kubo's default"),
	layouts[profileV1].namer(profileV1, "IPFS content id, profile unixfs-v1-2025"),
	layouts[profileV1Small].namer(profileV1Small, "IPFS content id, Pinata's default, kubo with --cid-version=1"),
}

// namer makes the namer that builds trees of this layout.
func (l layout) namer(profile, label string) sdk.Namer {
	return sdk.Namer{Scheme: "cid", Profile: profile, Label: label, New: l.start, Text: l.text}
}

// oneBlock reports whether a file of size bytes is a single block under a profile. A size
// of 0 is one that is not known.
func oneBlock(profile string, size int64) bool {
	l, known := layouts[profile]
	return known && size > 0 && size <= l.chunk
}

// text writes a name the way the network writes ids of this layout: version 0 in base58btc
// (Qm…), version 1 in base32. It writes nothing for a value that is no content id.
func (l layout) text(name sdk.Name) string {
	id, err := namedCID(name)
	if err != nil {
		return ""
	}
	if l.v0 && id.codec == codecDagPB && id.hash == hashSHA256 {
		return toDigits(id.multihash(), base58Digits)
	}
	return id.String()
}

// link is what a node says about one block below it.
type link struct {
	digest [sha256.Size]byte
	tsize  uint64 // the bytes of the block and of every block below it
	bytes  uint64 // the bytes of the file below it
}

// naming is one run over one file. It never holds the file: the bytes of a chunk go
// straight into the hash of its leaf, because Subject.Size tells how long each chunk will
// be before its bytes come, which the head of a wrapped leaf has to say. What a run keeps
// is one hash, for each layer of the tree the links not yet under a node (fewer than
// layout.links of 48 bytes each), and one node while it is written (about 55 bytes a link).
//
// A run counts on the size it was told, and strata keeps to it: a run is written no more
// bytes than that and asked for the name only after exactly that many (sdk.Naming). The
// run holds the same line itself, in over and in Sum, because it is what ends its loop: a
// byte beyond the size has no leaf to go into, and without that bound Write would open
// empty leaves for it without end.
type naming struct {
	layout
	size    int64     // the bytes the file has
	written int64     // the bytes that came so far
	over    bool      // more bytes came than the file was said to have
	leaf    hash.Hash // of the leaf being filled
	room    int64     // the bytes the leaf being filled still takes
	filling link      // that leaf, its digest still open
	layers  [][]link  // layers[0] are leaves, layers[i] nodes i links above a leaf
	node    []byte    // the node being written
}

func (l layout) start(file sdk.Subject) sdk.Naming {
	return &naming{layout: l, size: max(file.Size, 0), leaf: sha256.New()}
}

// Write takes the next bytes of the file.
func (n *naming) Write(p []byte) (int, error) {
	taken := len(p)
	for len(p) > 0 && !n.over {
		if n.room == 0 {
			if n.written == n.size {
				n.over = true // the file is longer than was said: it gets no name
				break
			}
			n.open(min(n.chunk, n.size-n.written))
		}
		take := int(min(int64(len(p)), n.room))
		n.leaf.Write(p[:take])
		n.room, n.written, p = n.room-int64(take), n.written+int64(take), p[take:]
		if n.room == 0 {
			n.close()
		}
	}
	return taken, nil
}

// Protocol Buffers field keys of the three messages a file tree is written in.
const (
	nodeData      = 0x0a // PBNode.Data, bytes
	nodeLinks     = 0x12 // PBNode.Links, a PBLink
	linkHash      = 0x0a // PBLink.Hash, bytes
	linkName      = 0x12 // PBLink.Name, string
	linkTsize     = 0x18 // PBLink.Tsize, varint
	fileType      = 0x08 // UnixFS Data.Type, varint
	fileData      = 0x12 // UnixFS Data.Data, bytes
	fileSize      = 0x18 // UnixFS Data.filesize, varint
	fileBlocksize = 0x20 // UnixFS Data.blocksizes, one varint for each link, not packed
	typeFile      = 2    // UnixFS Data.Type File
)

// open starts the leaf of the next chunk, which has length bytes. A wrapped leaf says its
// length before its bytes and again after them. kubo leaves the Data field out of a leaf
// without bytes: the empty file is the six bytes 0a 04 08 02 18 00.
func (n *naming) open(length int64) {
	n.leaf.Reset()
	n.room = length
	n.filling = link{tsize: uint64(length), bytes: uint64(length)}
	if n.raw {
		return
	}
	inner := []byte{fileType, typeFile}
	if length > 0 {
		inner = binary.AppendUvarint(append(inner, fileData), uint64(length))
	}
	tail := binary.AppendUvarint([]byte{fileSize}, uint64(length))
	head := binary.AppendUvarint([]byte{nodeData}, uint64(len(inner))+uint64(length)+uint64(len(tail)))
	n.leaf.Write(append(head, inner...))
	n.filling.tsize = uint64(len(head)+len(inner)) + uint64(length) + uint64(len(tail))
}

// close ends the leaf being filled and puts it into the tree.
func (n *naming) close() {
	if !n.raw {
		n.leaf.Write(binary.AppendUvarint([]byte{fileSize}, n.filling.bytes))
	}
	n.leaf.Sum(n.filling.digest[:0])
	n.add(0, n.filling)
}

// add puts a block into its layer. A layer that has the links of a full node becomes that
// node, in the layer above.
func (n *naming) add(layer int, block link) {
	if layer == len(n.layers) {
		n.layers = append(n.layers, nil)
	}
	if n.layers[layer] = append(n.layers[layer], block); len(n.layers[layer]) == n.links {
		n.raise(layer)
	}
}

// raise writes the node that links to every block of a layer, empties the layer and puts
// the node into the layer above.
func (n *naming) raise(layer int) {
	below := n.layers[layer]
	node := link{}
	n.node = n.node[:0]
	for _, b := range below {
		id := n.target(layer, b)
		entry := binary.AppendUvarint([]byte{linkHash}, uint64(len(id)))
		entry = append(append(entry, id...), linkName, 0)
		entry = binary.AppendUvarint(append(entry, linkTsize), b.tsize)
		n.node = binary.AppendUvarint(append(n.node, nodeLinks), uint64(len(entry)))
		n.node = append(n.node, entry...)
		node.tsize += b.tsize
		node.bytes += b.bytes
	}
	inner := binary.AppendUvarint([]byte{fileType, typeFile, fileSize}, node.bytes)
	for _, b := range below {
		inner = binary.AppendUvarint(append(inner, fileBlocksize), b.bytes)
	}
	n.node = binary.AppendUvarint(append(n.node, nodeData), uint64(len(inner)))
	n.node = append(n.node, inner...)
	node.tsize += uint64(len(n.node))
	node.digest = sha256.Sum256(n.node)
	n.layers[layer] = below[:0]
	n.add(layer+1, node)
}

// id is the content id of a block of a layer, as version 1 in binary: the name of the file
// where the block is the root. Only a raw leaf is a raw block.
func (n *naming) id(layer int, block link) []byte {
	id := cid{codec: codecDagPB, hash: hashSHA256, digest: block.digest[:]}
	if n.raw && layer == 0 {
		id.codec = codecRaw
	}
	return id.bytes()
}

// target writes the content id a node holds for a block of the layer below it: of version
// 0 the multihash alone.
func (n *naming) target(layer int, block link) []byte {
	if n.v0 {
		return cid{hash: hashSHA256, digest: block.digest[:]}.multihash()
	}
	return n.id(layer, block)
}

// Sum returns the content id of the root, as version 1 in binary whatever version the
// links inside the tree are of: one id has one value. It returns nothing when other bytes
// came than the file was said to have, which strata never asks of a run: such a tree
// would be another file's, or none.
func (n *naming) Sum() []byte {
	if n.over || n.written != n.size {
		return nil
	}
	if n.size == 0 {
		n.open(0)
		n.close()
	}
	// Every layer that is not the root alone becomes a node in the layer above. The top
	// layer never stays empty, and a layer that is raised makes the one above it.
	top := func() int { return len(n.layers) - 1 }
	for layer := 0; layer < top() || len(n.layers[layer]) > 1; layer++ {
		if len(n.layers[layer]) > 0 {
			n.raise(layer)
		}
	}
	return n.id(top(), n.layers[top()][0])
}
