package engine

import (
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// Match says how a sighting relates to the file that was asked for. Plugins only state
// what the network told them; this is the one place where that is weighed.
type Match string

const (
	// Exact: a cryptographic name the network gives for the copy equals the file's.
	Exact Match = "exact"
	// Probable: only a checksum agrees. A checksum guards against accidents, not intent.
	Probable Match = "probable"
	// Said: a name agrees, but it is not the copy's holder who states it, nor the index
	// that lists the copy: somebody else says so (sdk.Hearsay). Such a copy is shown and
	// never counts as the file: anyone can say it of any address, the statement stays when
	// the copy goes, and it can go while the copy stays.
	Said Match = "said"
	// ByName: the network gave no name that could be compared. The copy came by the file's
	// name, or at a link the user gave.
	ByName Match = "name"
	// Different: a name or the exact size disagrees, so these are other bytes.
	Different Match = "different"
)

// Passport is what the core knows about the file a survey asks for: its size and its names
// under every scheme, including schemes the network asked could not be asked by.
type Passport struct {
	Size  int64
	Names []sdk.Name
	// Pieces holds what a copy states of its bytes piece by piece (sdk.Pieces) against
	// the file's own bytes, and says whether every piece agrees. An error says in words
	// why that could not be done: then the claim proves nothing either way. It is nil
	// where nobody can read the file, and a claim of pieces is then passed over.
	Pieces func(claim sdk.Pieces) (agree bool, err error)
}

// checksums are schemes too weak to prove identity: 32 bits collide by accident.
var checksums = map[string]bool{"crc32": true}

// Judge weighs one sighting against the passport. Every other scheme strata computes
// resists finding a second file with the same name, which is what matters when the first
// file is the user's own; so one agreeing name of that kind is proof, however old the hash.
// It is proof only in the mouth of whoever holds or lists the copy: on hearsay it is Said.
//
// A copy that states the digest of each of its pieces (sdk.Pieces) is held against the
// file's own bytes, where no name settled it before and the file can be read: every piece
// agreeing is what a cryptographic name agreeing is, and one that differs is other bytes.
func Judge(p Passport, s sdk.Sighting) Match {
	match, _ := p.weigh(s)
	return match
}

// weigh is Judge, with a line for the conversation where the copy's pieces were held
// against the file, or could not be.
func (p Passport) weigh(s sdk.Sighting) (match Match, said string) {
	cryptographic, checksum := false, false
	for _, claimed := range s.Names {
		switch p.compare(claimed) {
		case differs:
			return Different, ""
		case agrees:
			if checksums[claimed.Scheme] {
				checksum = true
			} else {
				cryptographic = true
			}
		}
	}
	if p.Size > 0 && s.Size > 0 && !s.SizeApprox && s.Size != p.Size {
		return Different, ""
	}
	// The file is read again only for a copy nothing cheaper settled.
	if s.Pieces != nil && p.Pieces != nil && !cryptographic {
		agree, err := p.Pieces(*s.Pieces)
		switch {
		case err != nil:
			said = "What this copy states of its pieces was not held against the file: " + err.Error()
		case !agree:
			return Different, "The pieces this copy states were held against the file's own bytes: they are the pieces of other bytes."
		default:
			cryptographic = true
			said = "The pieces this copy states were held against the file's own bytes: every one agrees."
		}
	}
	switch {
	case (cryptographic || checksum) && s.Proof == sdk.Hearsay:
		return Said, said
	case cryptographic:
		return Exact, said
	case checksum:
		return Probable, said
	default:
		return ByName, said
	}
}

// reads reports whether weighing s would read the file: the copy states pieces, the file
// can be read, and nothing cheaper settles it, neither a name or a size that differs nor
// a cryptographic name that agrees.
func (p Passport) reads(s sdk.Sighting) bool {
	if s.Pieces == nil || p.Pieces == nil {
		return false
	}
	cheap := s
	cheap.Pieces = nil
	match, _ := p.weigh(cheap)
	return match == ByName || match == Probable || (match == Said && !p.named(s))
}

// named reports whether a cryptographic name of the copy is one of the file's.
func (p Passport) named(s sdk.Sighting) bool {
	for _, claimed := range s.Names {
		if !checksums[claimed.Scheme] && p.compare(claimed) == agrees {
			return true
		}
	}
	return false
}

// What one name a copy claims says about the file.
const (
	silent  = iota // nothing either way
	agrees         // the file has this name
	differs        // the file has another name where these bytes could have only one
)

// compare holds one claimed name against the file's names of the same scheme. A scheme the
// passport does not have says nothing. Under a scheme that names bytes by themselves, a
// different value means different bytes. Under a scheme with profiles it means nothing: the
// passport holds the file's name under the profiles strata knows, and the copy may have been
// made under another (other block sizes, another layout), with a name nobody here computed.
func (p Passport) compare(claimed sdk.Name) int {
	verdict := silent
	for _, own := range p.Names {
		switch {
		case own.Scheme != claimed.Scheme:
		case strings.EqualFold(own.Value, claimed.Value):
			return agrees
		case own.Profile == "":
			verdict = differs
		}
	}
	return verdict
}
