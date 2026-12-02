package passport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/SaibotiX/strata/sdk"
)

// Ask runs a namer that has a program of the user's compute the name (sdk.Namer.Ask): it
// hands the namer the bytes read from r, of a file that is as about says, and returns the
// name together with the SHA-256 of what was handed over, for the caller to hold against
// the file it meant. The file's name reaches only a namer that declares it names by it.
//
// Plugin code is run guarded, as Brought runs it. An error the namer returns comes back as
// it is, with its words and its class. A name is returned only if the namer read the bytes
// to their end, and r held as many as about.Size says: a name for part of a file, or for a
// file that changed, is nobody's name.
func Ask(ctx context.Context, n sdk.Namer, h sdk.Host, about sdk.Subject, r io.Reader, trace func(line string)) (name sdk.Name, sum string, err error) {
	if !n.UsesLabel {
		about.Label = ""
	}
	if trace == nil {
		trace = func(string) {}
	}
	over := &handed{from: r, left: about.Size, sum: sha256.New()}
	var raw []byte
	func() {
		defer func() {
			if broke := recover(); broke != nil {
				err = fmt.Errorf("its code broke (%v): a fault in the plugin, not in the file", broke)
			}
		}()
		raw, err = n.Ask(ctx, h, about, over, trace)
	}()
	switch {
	case err != nil:
	case over.short:
		err = fmt.Errorf("the file holds fewer than the %d bytes it had when it was added: it changed", about.Size)
	case over.left > 0:
		err = fmt.Errorf("it gave a name after reading %d of the file's %d bytes, and only a file that was handed over whole has one", about.Size-over.left, about.Size)
	case len(raw) == 0:
		err = errors.New("it gave no name")
	case len(raw) > sdk.NameLimit:
		err = fmt.Errorf("it gave a name of %d bytes, and a name has at most %d", len(raw), sdk.NameLimit)
	}
	if err != nil {
		return sdk.Name{}, "", fmt.Errorf("the name %q (%s, %s) was not computed: %w", n.Label, n.Scheme, n.Profile, err)
	}
	return sdk.Name{Scheme: n.Scheme, Profile: n.Profile, Value: hex.EncodeToString(raw)}, hex.EncodeToString(over.sum.Sum(nil)), nil
}

// handed is the file as a namer reads it: exactly as many bytes as it was told, then the
// end, with their SHA-256 taken on the way.
type handed struct {
	from  io.Reader
	left  int64
	sum   hash.Hash
	short bool // from ended before left was 0
}

func (h *handed) Read(p []byte) (int, error) {
	if h.left == 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > h.left {
		p = p[:h.left]
	}
	n, err := h.from.Read(p)
	h.sum.Write(p[:n])
	h.left -= int64(n)
	if err == io.EOF {
		if h.left > 0 {
			h.short = true
			return n, io.ErrUnexpectedEOF
		}
		err = nil
	}
	return n, err
}
