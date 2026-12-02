package sdktest

import (
	"io"
	"testing"

	"github.com/SaibotiX/strata/internal/passport"
	"github.com/SaibotiX/strata/sdk"
)

// PiecesAgree says what strata makes of the pieces a sighting states (sdk.Sighting.Pieces)
// for a file of size bytes read from r, with the code strata holds them against a file by:
// true where every piece agrees, and the copy is then the file; false where one differs,
// and the copy is other bytes. A plugin that reads the description of a torrent is tested
// so: the sighting it reports for a fixture is held against the bytes the fixture was made
// of (Pattern gives bytes of any size that a tool can be given too), and against others.
//
// A claim strata could hold against no file of that size fails the test, in the words the
// conversation would show: digests that do not fit the size and the length of a piece, a
// hash strata holds no file against, more digests than sdk.PiecesLimit. So does a sighting
// that states no pieces.
func PiecesAgree(t testing.TB, s sdk.Sighting, r io.Reader, size int64) bool {
	t.Helper()
	if s.Pieces == nil {
		t.Fatalf("the sighting %s states no pieces", s.Locator)
	}
	agree, _, err := passport.HoldPieces(r, size, *s.Pieces)
	if err != nil {
		t.Fatalf("the pieces of %s cannot be held against a file of %d bytes: %v", s.Locator, size, err)
	}
	return agree
}
