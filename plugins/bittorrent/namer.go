package bittorrent

import (
	"crypto/sha1"
	"hash"
	"strconv"

	"github.com/SaibotiX/strata/sdk"
)

// A torrent is named by its infohash: the SHA-1 of its "info dictionary", a description of
// the content in bencoding (BEP 3). For a
// torrent of one file that description is four entries, in this order:
//
//	d 6:length i<bytes>e 4:name <n>:<file name> 12:piece length i<bytes>e 6:pieces <20n>:<SHA-1 of each piece> e
//
// So the infohash follows from the bytes, the file's name and the length of a piece, and
// from nothing else as long as the program that made the torrent wrote no further entry. A
// profile here is one program's choice when nothing is changed: its rule for the piece
// length. Both programs below write exactly the four entries, and so do the torrents many
// operating system projects hand out.
//
// Such a name is a guess that somebody shared the file under the name the user's file has,
// with one of these programs and untouched settings. A torrent made any other way has
// another infohash for the same bytes and is found through its magnet: link alone.
const scheme = "btih"

// The profiles. An id is for good, and so is what its namer computes:
// other settings are another profile with another id.
const (
	// profileMktorrent is mktorrent 1.1 with untouched settings: pieces of 256 KiB (2^18
	// bytes) whatever the size.
	profileMktorrent = "mktorrent-1"
	// profileTransmission is Transmission 4 with untouched settings: a piece length by
	// the size of the file, in seven steps.
	profileTransmission = "transmission-4"
)

// namers are the namers of this plugin, one for each profile.
var namers = []sdk.Namer{
	namer(profileMktorrent, "BitTorrent infohash, as mktorrent makes the torrent (pieces of 256 KiB)", fixedPieces),
	namer(profileTransmission, "BitTorrent infohash, as Transmission 4 makes the torrent", transmissionPieces),
}

// fixedPieces is mktorrent's piece length: 256 KiB for a file of any size.
func fixedPieces(int64) int64 { return 256 << 10 }

// transmissionPieces is the piece length Transmission 4 chooses for a torrent of size
// bytes: 32 KiB below 50 MiB, and twice as much from each of 50, 150, 350, 512, 1024 and
// 2048 MiB on.
func transmissionPieces(size int64) int64 {
	length := int64(32 << 10)
	for _, from := range [...]int64{50 << 20, 150 << 20, 350 << 20, 512 << 20, 1024 << 20, 2048 << 20} {
		if size >= from {
			length *= 2
		}
	}
	return length
}

// namer makes the namer of one profile: rule says how long a piece is for a file of some
// size.
func namer(profile, label string, rule func(size int64) int64) sdk.Namer {
	return sdk.Namer{Scheme: scheme, Profile: profile, Label: label, UsesLabel: true,
		New: func(file sdk.Subject) sdk.Naming { return start(file, rule(max(file.Size, 0))) }}
}

// naming is one run over one file. It never holds the file, and not its piece hashes
// either: everything the description says before the piece hashes is known from the
// subject, so each piece's SHA-1 goes straight into the SHA-1 of the description. A run
// keeps two hashes in progress and nothing else.
//
// A run counts on the size it was told, and strata keeps to it: a run is written no more
// bytes than that and asked for the name only after exactly that many (sdk.Naming). The
// description states the size and the number of pieces before the bytes come, so other
// bytes than were told have no name here: Sum then returns none.
type naming struct {
	info    hash.Hash // of the description, as far as it is written
	piece   hash.Hash // of the piece being filled
	length  int64     // the bytes in a piece; the last piece may have fewer
	room    int64     // the bytes the piece being filled still takes
	size    int64     // the bytes the file has
	written int64     // the bytes that came so far
}

func start(file sdk.Subject, pieceLength int64) sdk.Naming {
	n := &naming{info: sha1.New(), piece: sha1.New(), length: pieceLength, room: pieceLength, size: max(file.Size, 0)}
	pieces := (n.size + pieceLength - 1) / pieceLength
	head := "d6:lengthi" + strconv.FormatInt(n.size, 10) + "e" +
		"4:name" + strconv.Itoa(len(file.Label)) + ":" + file.Label +
		"12:piece lengthi" + strconv.FormatInt(pieceLength, 10) + "e" +
		"6:pieces" + strconv.FormatInt(pieces*sha1.Size, 10) + ":"
	n.info.Write([]byte(head))
	return n
}

// Write takes the next bytes of the file.
func (n *naming) Write(p []byte) (int, error) {
	taken := len(p)
	n.written += int64(taken)
	for len(p) > 0 {
		take := int(min(int64(len(p)), n.room))
		n.piece.Write(p[:take])
		n.room, p = n.room-int64(take), p[take:]
		if n.room == 0 {
			n.close()
		}
	}
	return taken, nil
}

// close ends the piece being filled and writes its hash into the description.
func (n *naming) close() {
	var digest [sha1.Size]byte
	n.info.Write(n.piece.Sum(digest[:0]))
	n.piece.Reset()
	n.room = n.length
}

// Sum returns the infohash: 20 bytes. It returns nothing when other bytes came than the
// file was said to have, which strata never asks of a run: the description would state a
// size and a number of pieces that are not those of the bytes.
func (n *naming) Sum() []byte {
	if n.written != n.size {
		return nil
	}
	if n.room < n.length {
		n.close() // the last piece is shorter than the others
	}
	n.info.Write([]byte("e"))
	return n.info.Sum(nil)
}
