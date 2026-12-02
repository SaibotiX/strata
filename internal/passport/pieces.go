package passport

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/SaibotiX/strata/sdk"
)

// pieceHashes are the hashes a claim of pieces (sdk.Pieces) can be held against a file
// under. Each resists the search for other bytes with the same digest of a piece that is
// the user's own, as the names of a whole file do.
var pieceHashes = map[string]func() hash.Hash{"sha1": sha1.New}

// CheckPieces says in words what is wrong with a claim of pieces as one about a file of
// size bytes, or nil where it can be held against such a file. A claim under a hash strata does not
// hold a file against is no fault of the claim: it is ErrUnknownPieces.
func CheckPieces(claim sdk.Pieces, size int64) error {
	newHash, known := pieceHashes[claim.Scheme]
	switch {
	case !known:
		return fmt.Errorf("%w: %q", ErrUnknownPieces, claim.Scheme)
	case size <= 0:
		return errors.New("a file without a byte has no pieces")
	case claim.Length <= 0:
		return fmt.Errorf("a piece holds at least one byte, not %d", claim.Length)
	case len(claim.Digests) > sdk.PiecesLimit:
		return fmt.Errorf("the digests of the pieces take %d bytes, and strata looks at %d at most", len(claim.Digests), sdk.PiecesLimit)
	}
	pieces := (size + claim.Length - 1) / claim.Length
	if want := pieces * int64(newHash().Size()); int64(len(claim.Digests)) != want {
		return fmt.Errorf("%d bytes in pieces of %d are %d pieces, whose digests take %d bytes, not %d",
			size, claim.Length, pieces, want, len(claim.Digests))
	}
	return nil
}

// ErrUnknownPieces is the answer to a claim under a hash strata holds no file against.
var ErrUnknownPieces = errors.New("strata holds no file against pieces under the hash")

// HoldPieces reads a file of size bytes from r once and says whether every piece of it has
// the digest the claim states. It returns the SHA-256 of what it read beside that, for the
// caller to hold against the file it meant: a verdict about other bytes is nobody's. The
// file is read to its end also where a piece differs early, since only then is it known
// whose bytes these were.
func HoldPieces(r io.Reader, size int64, claim sdk.Pieces) (agree bool, sum string, err error) {
	if err := CheckPieces(claim, size); err != nil {
		return false, "", err
	}
	whole, piece := sha256.New(), pieceHashes[claim.Scheme]()
	agree = true
	digests := claim.Digests
	room := make([]byte, 1<<20)
	var digest []byte
	for left := size; left > 0; {
		length := min(claim.Length, left)
		piece.Reset()
		switch read, err := io.CopyBuffer(io.MultiWriter(whole, piece), io.LimitReader(r, length), room); {
		case err != nil:
			return false, "", fmt.Errorf("reading the file failed: %w", err)
		case read < length:
			return false, "", fmt.Errorf("the file holds fewer than the %d bytes it had: it changed", size)
		}
		digest = piece.Sum(digest[:0])
		if !bytes.Equal(digest, digests[:len(digest)]) {
			agree = false
		}
		digests = digests[len(digest):]
		left -= length
	}
	var one [1]byte
	if n, _ := r.Read(one[:]); n > 0 {
		return false, "", fmt.Errorf("the file is larger than the %d bytes it had: it changed", size)
	}
	return agree, hex.EncodeToString(whole.Sum(nil)), nil
}
