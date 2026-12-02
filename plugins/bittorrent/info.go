package bittorrent

import (
	"encoding/hex"
	"errors"
	"strings"
	"sync"

	"github.com/SaibotiX/strata/sdk"
)

// What the description of a torrent says of its content, as far as a file can be held
// against it. There are three kinds (BEP 3, BEP 52):
//
//   - Version 1 with one file: "length", and "pieces", the SHA-1 of each "piece length"
//     bytes of it. Those cover the file from its first byte to its last, so a copy states
//     them and the core holds them against the user's file (sdk.Pieces).
//   - Version 1 with several files ("files"): the pieces run over the files laid end to
//     end, so the first and the last piece of a file hold bytes of its neighbours. No
//     claim covers one file: such a copy states a size and nothing more. One exception:
//     where no file in it has the user's size and all of them together have, the pieces
//     are stated for all of it, which is what they cover: a file of that size is then
//     held against the files laid end to end, and is other bytes unless it is just that.
//   - Version 2, and a hybrid of both ("meta version" 2): the "file tree" names each file
//     by its "pieces root", which follows from that file's bytes alone and is a name the
//     passport of every file has (btpiecesroot). A hybrid states the pieces of version 1
//     too; the root says the same in 32 bytes.
//
// A description comes from strangers and is believed for what it is because its SHA-1 is
// the infohash. What it holds is still read as a stranger's.

const (
	// rootScheme is the passport's name for the pieces root of version 2 (BEP 52).
	rootScheme = "btpiecesroot"
	// descriptionDepth is how deep a description may nest: the folders of a file tree lie
	// in one another, each a dictionary.
	descriptionDepth = 64
	// maxFiles is the most files read of one description. One that holds more is not
	// searched for a file of the user's size.
	maxFiles = 1 << 16
)

// described is one file of a torrent: its length and, in a torrent of version 2, the
// root of its pieces.
type described struct {
	length int64
	root   string // 32 raw bytes, or empty
}

// description is what a torrent's description says.
type description struct {
	title    string
	version2 bool        // it has the file tree of version 2
	single   bool        // version 1 with one file: length, pieceLength and pieces describe it
	files    []described // every file but padding
	more     bool        // it holds more files than maxFiles
	total    int64       // the lengths of all files together
	// Of version 1, the pieces of everything in it laid end to end:
	pieceLength int64
	pieces      string
	// padded says that padding files lie between its files (BEP 47): the pieces then
	// cover bytes that are no file's.
	padded bool
}

// readDescription reads an info dictionary.
func readDescription(raw []byte) (*description, error) {
	v, rest, err := decodeValue(raw, descriptionDepth)
	if err != nil || v.kind != 'd' || len(rest) > 0 {
		return nil, errors.New("it is not a bencoded dictionary")
	}
	d := &description{title: tidy(v.dict["name"].text, 200)}
	add := func(f described) {
		if f.length < 0 {
			return
		}
		if d.total += f.length; d.total < 0 {
			d.total = 1<<63 - 1
		}
		if len(d.files) == maxFiles {
			d.more = true
			return
		}
		d.files = append(d.files, f)
	}
	tree, files, length := v.dict["file tree"], v.dict["files"], v.dict["length"]
	switch {
	case v.dict["meta version"].num == 2 && tree.kind == 'd':
		// "Implementations must check this field first" (BEP 52).
		d.version2 = true
		walkTree(tree, add)
	case length.kind == 'i' && files.kind == 0:
		if length.num < 0 {
			return nil, errors.New("it states a length below nothing")
		}
		d.single = true
		d.pieceLength, d.pieces = v.dict["piece length"].num, v.dict["pieces"].text
		add(described{length: length.num})
	case files.kind == 'l':
		d.pieceLength, d.pieces = v.dict["piece length"].num, v.dict["pieces"].text
		for _, f := range files.list {
			// "p = padding file": synthetic, "to let the following file start at a piece
			// boundary" (BEP 47), and no file anybody shares.
			switch {
			case f.dict["length"].kind != 'i':
			case strings.Contains(f.dict["attr"].text, "p"):
				d.padded = d.padded || f.dict["length"].num > 0
			default:
				add(described{length: f.dict["length"].num})
			}
		}
	default:
		return nil, errors.New("it names neither one file nor several")
	}
	return d, nil
}

// walkTree finds the files of a file tree (BEP 52): a dictionary whose keys are the
// parts of a path, where the entry under the empty key describes a file ("Entries with
// zero-length keys describe the properties of the composed path at that point").
func walkTree(at value, add func(described)) {
	for key, below := range at.dict {
		if below.kind != 'd' {
			continue
		}
		if key == "" {
			if below.dict["length"].kind == 'i' {
				f := described{length: below.dict["length"].num}
				if root := below.dict["pieces root"].text; len(root) == 32 {
					f.root = root
				}
				add(f)
			}
			continue
		}
		walkTree(below, add)
	}
}

// state writes into a sighting what the description says of the one file in it that
// could be the user's, whose size is size. The plugin compares nothing but lengths, to
// know which file of several is meant; what the bytes are is the core's to judge. A title
// the sighting has already stays: an index calls a torrent what it likes. say takes the
// lines for the conversation.
func (d *description) state(s *sdk.Sighting, size int64, say func(format string, args ...any)) {
	if s.Title == "" {
		s.Title = d.title
	}
	hash := s.Names[0].Value
	if d.single {
		s.Size, s.SizeApprox = d.files[0].length, false
		if !d.statePieces(s) {
			say("The description of %s states no pieces a file could be held against.", hash)
		}
		return
	}
	var match []described
	for _, f := range d.files {
		if f.length == size && size > 0 {
			match = append(match, f)
		}
	}
	switch {
	case d.more:
		// Too many files to look through: what it holds stays unknown.
		say("The description of %s holds more than %d files: strata does not look through them for yours.", hash, maxFiles)
	case len(match) == 0:
		// No file in it has the file's size: the size of all of it is stated, which is
		// not the file's, unless its files together have that size. Then the pieces say
		// whether the file is those files laid end to end, where they cover nothing else.
		s.Size, s.SizeApprox = d.total, false
		if d.total == size && size > 0 && !d.version2 && !d.padded && d.statePieces(s) {
			say("The description of %s holds %d files, none of your file's size, which together have that size: its pieces, "+
				"which run over all of them laid end to end, are held against your file.", hash, len(d.files))
		}
	case len(match) > 1 && d.version2:
		s.Size, s.SizeApprox = size, false
		say("The description of %s holds %d files of your file's size: which of them could be yours is not known, "+
			"so none is held against it.", hash, len(match))
	case d.version2 && match[0].root != "":
		s.Size, s.SizeApprox = size, false
		s.Names = append(s.Names, sdk.Name{Scheme: rootScheme, Value: hex.EncodeToString([]byte(match[0].root))})
	default:
		// One file among several of version 1 has the file's size: its pieces hold bytes
		// of its neighbours, so nothing can be held against it.
		s.Size, s.SizeApprox = size, false
	}
}

// statePieces writes the pieces of version 1 into a sighting whose Size is what they
// cover, and reports whether it did: the digests as they stand, where they are what
// content of that length in pieces of that length has. Anything else could be held
// against no file.
func (d *description) statePieces(s *sdk.Sighting) bool {
	pieces := int64(0)
	if d.pieceLength > 0 {
		pieces = (s.Size + d.pieceLength - 1) / d.pieceLength
	}
	if pieces == 0 || int64(len(d.pieces)) != 20*pieces || len(d.pieces) > sdk.PiecesLimit {
		return false
	}
	s.Pieces = &sdk.Pieces{Scheme: "sha1", Length: d.pieceLength, Digests: []byte(d.pieces)}
	return true
}

// shelf is what one call knows of the descriptions of the torrents it meets: those kept
// from earlier calls, each looked for once, and those read from peers in this call. Every
// copy of a torrent states what its description says of the file, whichever source told
// of the copy: the description is the torrent's, believed because its SHA-1 is the
// infohash, and no word of the source's.
type shelf struct {
	n     *network
	mu    sync.Mutex
	known map[infohash]*description // nil: looked for, and none is kept
	said  map[infohash]bool         // what it says of the file was put into the conversation
	late  []waiting                 // copies of rows that wait for the end of the call
}

func (n *network) newShelf() *shelf {
	return &shelf{n: n, known: map[infohash]*description{}, said: map[infohash]bool{}}
}

// of returns the description of a torrent, or nil where none is known.
func (k *shelf) of(out sdk.Sink, hash infohash) *description {
	k.mu.Lock()
	defer k.mu.Unlock()
	d, looked := k.known[hash]
	if !looked {
		d = k.n.recallDescription(out, hash)
		k.known[hash] = d
		if d != nil {
			sdk.Tracef(out, "The description of %s is kept from an earlier check: what it says of your file is stated with every "+
				"copy of that torrent, and nobody is asked for it again.", hash)
		}
	}
	return d
}

// put notes a description that was read in this call.
func (k *shelf) put(hash infohash, d *description) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.known[hash] = d
}

// state writes into a copy of a torrent what its description says of a file of that size,
// where one is known. The lines about it reach the conversation once for a torrent,
// however many sources showed a copy of it.
func (k *shelf) state(out sdk.Sink, s *sdk.Sighting, hash infohash, size int64) {
	d := k.of(out, hash)
	if d == nil {
		return
	}
	k.mu.Lock()
	first := !k.said[hash]
	k.said[hash] = true
	k.mu.Unlock()
	d.state(s, size, func(format string, args ...any) {
		if first {
			sdk.Tracef(out, format, args...)
		}
	})
}

// found takes a copy a row showed. It waits for the end of the call, when a description
// that the DHT's part of the call read from peers is known too, and is reported then, in
// the order the copies came (report). own says the torrent is a guess of the file: the
// core knows such a copy by its infohash, and its description is never read or stated.
func (k *shelf) found(s sdk.Sighting, own bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.late = append(k.late, waiting{s, own})
}

// waiting is a copy of a row that waits for the end of the call.
type waiting struct {
	copy sdk.Sighting
	own  bool
}

// report reports the copies that waited, each with what its torrent's description says
// of a file of that size.
func (k *shelf) report(out sdk.Sink, size int64) {
	k.mu.Lock()
	late := k.late
	k.late = nil
	k.mu.Unlock()
	for _, w := range late {
		if hash, err := parseMagnet(w.copy.Locator); err == nil && !w.own {
			k.state(out, &w.copy, hash, size)
		}
		out.Found(w.copy)
	}
}
