package core

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"

	"github.com/SaibotiX/strata/internal/ledger"
	"github.com/SaibotiX/strata/internal/passport"
	"github.com/SaibotiX/strata/sdk"
)

// A copy can state the digest of each of its pieces where the network has no name for its
// bytes as a whole (sdk.Pieces). Whether those are the pieces of the user's file only the
// file's bytes can say, and strata keeps no file: so the file is read again where it was
// added from, as it is for a name a program of the user's computes (asked.go). This file
// does that read, once for each claim while strata runs.

// maxHeld is how many verdicts are remembered. Beyond it all are forgotten: a verdict
// costs one read of a file to have again and nothing else.
const maxHeld = 4096

// pieces returns what a survey of file holds a copy's pieces against (engine.Passport).
// Nothing of a verdict reaches a plugin: it is the engine's to weigh and to say.
func (c *Core) pieces(file ledger.File) func(sdk.Pieces) (bool, error) {
	return func(claim sdk.Pieces) (bool, error) {
		// A claim that could never be held is said before anything is read, also for a
		// file that cannot be read.
		if err := passport.CheckPieces(claim, file.Size); err != nil {
			return false, err
		}
		key := heldKey(file.ID, claim)
		c.mu.Lock()
		agree, known := c.held[key]
		c.mu.Unlock()
		if known {
			return agree, nil
		}
		agree, err := c.hold(file, claim)
		if err != nil {
			return false, err
		}
		c.mu.Lock()
		if len(c.held) >= maxHeld {
			clear(c.held)
		}
		c.held[key] = agree
		c.mu.Unlock()
		return agree, nil
	}
}

// hold reads a library file as it lies where it was added from and says whether the claim
// states its pieces. A verdict comes only from the bytes the file had when it was added.
func (c *Core) hold(file ledger.File, claim sdk.Pieces) (bool, error) {
	if file.Path == "" {
		return false, fmt.Errorf("%s came through the browser, and strata keeps no file. Add it from where it lies, by its path, and its bytes can be read again",
			file.Label)
	}
	moved := func() error {
		return fmt.Errorf("%s no longer lies at %s as it was added, and strata keeps no file. Add it again from where it lies now",
			file.Label, file.Path)
	}
	from, err := os.Open(file.Path)
	if err != nil {
		return false, moved()
	}
	defer from.Close()
	if info, err := from.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() != file.Size {
		return false, moved()
	}
	agree, sum, err := passport.HoldPieces(from, file.Size, claim)
	if err != nil || sum != file.ID {
		return false, moved()
	}
	return agree, nil
}

// heldKey names one claim about one file: the file, and the SHA-256 of all the claim says.
func heldKey(fileID string, claim sdk.Pieces) [2]string {
	sum := sha256.New()
	sum.Write([]byte(claim.Scheme))
	sum.Write([]byte{0})
	binary.Write(sum, binary.BigEndian, claim.Length)
	sum.Write(claim.Digests)
	return [2]string{fileID, string(sum.Sum(nil))}
}
