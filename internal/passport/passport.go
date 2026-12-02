// Package passport computes every name of one file: the same bytes are called something
// different on every network, and a passport is the whole translation table for one file.
//
// Each naming scheme has its own file in this package. All of them here are pure: the name
// depends on the bytes alone. A name that also depends on settings (an IPFS CID), and with
// them on the file's name (a v1 torrent's infohash), holds under a profile, and the network
// that needs it brings the code that computes it, an sdk.Namer: Brought runs such a namer in
// the same read as the pure ones.
package passport

import (
	"context"
	"fmt"
	"io"
	"sync"

	"github.com/SaibotiX/strata/sdk"
)

// Namer is one naming scheme, or one profile of a scheme a plugin brings.
type Namer interface {
	// Scheme is the stable identifier of the scheme, e.g. "sha256" or "ed2k".
	Scheme() string
	// Profile is the id of the settings the name holds under; "" for a pure scheme.
	Profile() string
	// Label is what people call it, e.g. "eD2k hash".
	Label() string
	// New starts naming a file of exactly size bytes.
	New(size int64) Hasher
}

// Hasher receives a file's bytes in order and then reports their name.
type Hasher interface {
	io.Writer
	// Name returns the name as the raw digest in lower-case hexadecimal, or "" when the
	// scheme defines no name for these bytes. Forms renders it the way networks write it.
	Name() string
}

// Passport is every name of one file.
type Passport struct {
	Size  int64
	Names []sdk.Name
	// Faults says, for each namer of a plugin that broke or gave no usable name, what went
	// wrong. The passport lacks that name and is right in every other.
	Faults []error
}

// Name returns the value under a scheme, or "" when the passport has none.
func (p Passport) Name(scheme string) string {
	for _, n := range p.Names {
		if n.Scheme == scheme {
			return n.Value
		}
	}
	return ""
}

// blockSize is how much is read at a time and handed to all hashers together.
const blockSize = 1 << 20

// Compute reads exactly size bytes from r once and returns their name under every namer, in
// the order of namers. It fails if r holds fewer or more bytes than size: a file that changed
// while it was read has no passport.
func Compute(ctx context.Context, r io.Reader, size int64, namers []Namer) (Passport, error) {
	hashers := make([]Hasher, len(namers))
	feeds := make([]chan []byte, len(namers))
	var block, workers sync.WaitGroup
	for i, namer := range namers {
		hashers[i] = namer.New(size)
		feeds[i] = make(chan []byte)
		workers.Add(1)
		// One goroutine per scheme: the hashers run in parallel but in lockstep, block by
		// block, so a single buffer is shared and never written while a hasher reads it.
		go func(h Hasher, feed <-chan []byte) {
			defer workers.Done()
			for p := range feed {
				h.Write(p) // hash writers never fail
				block.Done()
			}
		}(hashers[i], feeds[i])
	}
	stop := func() {
		for _, feed := range feeds {
			close(feed)
		}
		workers.Wait()
	}

	buf := make([]byte, blockSize)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			stop()
			return Passport{}, err
		}
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			total += int64(n)
			if total > size {
				stop()
				return Passport{}, fmt.Errorf("the file is larger than the %d bytes announced: it changed while being read", size)
			}
			block.Add(len(feeds))
			for _, feed := range feeds {
				feed <- buf[:n]
			}
			block.Wait()
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			stop()
			return Passport{}, fmt.Errorf("reading the file failed: %w", err)
		}
	}
	stop()
	if total != size {
		return Passport{}, fmt.Errorf("the file holds %d bytes, not the %d announced: it changed while being read", total, size)
	}

	p := Passport{Size: size}
	for i, namer := range namers {
		value := hashers[i].Name()
		if run, plugin := hashers[i].(*run); plugin && run.fault != nil {
			p.Faults = append(p.Faults, fmt.Errorf("the name %q (%s, %s) was not computed: %w",
				namer.Label(), namer.Scheme(), namer.Profile(), run.fault))
			continue
		}
		if value != "" {
			p.Names = append(p.Names, sdk.Name{Scheme: namer.Scheme(), Profile: namer.Profile(), Value: value})
		}
	}
	return p, nil
}

// Pure returns the built-in schemes, whose names depend on the bytes alone, in the order
// they are shown to people.
func Pure() []Namer {
	return []Namer{
		SHA256, SHA512, SHA1, MD5, CRC32, GitBlob, ED2K, AICH, TTH, BTPiecesRoot,
	}
}

// scheme is the Namer used by every built-in scheme.
type scheme struct {
	id, label string
	start     func(size int64) Hasher
}

func (s scheme) Scheme() string        { return s.id }
func (s scheme) Profile() string       { return "" }
func (s scheme) Label() string         { return s.label }
func (s scheme) New(size int64) Hasher { return s.start(size) }
