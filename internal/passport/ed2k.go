package passport

import (
	"encoding/hex"
	"hash"

	"github.com/SaibotiX/strata/sdk/md4"
)

// ED2K is the file hash of the eDonkey2000 network (eMule, aMule, Kad).
//
// The file is cut into parts of 9,728,000 bytes and each part is hashed with MD4. A file
// smaller than one part is named by the MD4 of its bytes; any other file by the MD4 of all
// its part hashes in order. A file whose size is an exact multiple of the part size ends
// with an empty part whose hash is included, which is what eMule and aMule compute.
var ED2K Namer = scheme{"ed2k", "eD2k hash", func(int64) Hasher {
	return &ed2kHasher{part: md4.New()}
}}

const ed2kPartSize = 9728000

type ed2kHasher struct {
	part   hash.Hash // MD4 of the part being filled
	filled int       // bytes in the part being filled
	parts  []byte    // MD4 of every completed part, concatenated
}

func (h *ed2kHasher) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if h.filled == ed2kPartSize {
			h.parts = h.part.Sum(h.parts)
			h.part.Reset()
			h.filled = 0
		}
		take := min(len(p), ed2kPartSize-h.filled)
		h.part.Write(p[:take])
		h.filled += take
		p = p[take:]
	}
	return n, nil
}

func (h *ed2kHasher) Name() string {
	if len(h.parts) == 0 && h.filled < ed2kPartSize {
		return hex.EncodeToString(h.part.Sum(nil))
	}
	all := h.parts
	if h.filled == ed2kPartSize {
		// The last part is full: close it and add the empty part that follows it.
		all = h.part.Sum(all[:len(all):len(all)])
		all = md4.New().Sum(all)
	} else {
		all = h.part.Sum(all[:len(all):len(all)])
	}
	root := md4.New()
	root.Write(all)
	return hex.EncodeToString(root.Sum(nil))
}
