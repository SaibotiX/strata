package usenet

// PAR2, the recovery files posted beside most binaries (Parity Volume Set Specification
// 2.0, parchive.github.io). A PAR2 file is a row of packets, each with a checksum of
// its own:
//
//	 8  "PAR2\0PKT"
//	 8  length of the packet, header included (little endian, a multiple of 4)
//	16  MD5 of everything after this field
//	16  id of the recovery set
//	16  type, for example "PAR 2.0\0FileDesc"
//	 ?  body
//
// The file description packet names one file of the set: its MD5, its length and its name.
// That is the strongest thing a post says about its own bytes, and the small index file of
// a set (name.par2, without recovery data) holds it for every file.

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"unicode/utf16"
)

// par2File is one file a PAR2 set describes.
type par2File struct {
	name string
	size int64
	md5  string // of the whole file, lower-case hex
}

var (
	par2Magic    = []byte("PAR2\x00PKT")
	par2FileDesc = []byte("PAR 2.0\x00FileDesc")
	par2Unicode  = []byte("PAR 2.0\x00UniFileN")
)

// par2Header is the length of a packet header; maxPar2Files bounds what one index may list.
const (
	par2Header   = 64
	maxPar2Files = 4096
)

// parsePar2 returns the files described by the intact packets in data. Damaged, cut-off
// and unknown packets are skipped, as the specification asks.
func parsePar2(data []byte) []par2File {
	var files []par2File
	byID := map[string]int{}       // file id -> index in files
	unicode := map[string]string{} // file id -> its name from a Unicode Filename packet
	// Honest data is checksummed once. Data made of packet headers that lie about their
	// length would be checksummed again and again, so the work is bounded.
	work := 4 * len(data)
	for at := 0; work > 0; {
		found := bytes.Index(data[at:], par2Magic)
		if found < 0 || len(data)-(at+found) < par2Header {
			break
		}
		start := at + found
		at = start + len(par2Magic) // where to look on if this is no intact packet
		length := binary.LittleEndian.Uint64(data[start+8:])
		if length < par2Header || length%4 != 0 || length > uint64(len(data)-start) {
			continue
		}
		packet := data[start : start+int(length)]
		work -= len(packet)
		if sum := md5.Sum(packet[32:]); !bytes.Equal(sum[:], packet[16:32]) {
			continue
		}
		at = start + int(length)
		kind, body := packet[48:64], packet[par2Header:]
		switch {
		case bytes.Equal(kind, par2FileDesc) && len(body) > 56 && len(files) < maxPar2Files:
			// 16 file id, 16 MD5 of the file, 16 MD5 of its first 16 kB, 8 length, name.
			id := string(body[:16])
			size := binary.LittleEndian.Uint64(body[48:56])
			if _, seen := byID[id]; seen || size > 1<<62 {
				continue
			}
			byID[id] = len(files)
			files = append(files, par2File{
				name: tidy(decodeText(bytes.TrimRight(body[56:], "\x00"))),
				size: int64(size),
				md5:  hex.EncodeToString(body[16:32]),
			})
		case bytes.Equal(kind, par2Unicode) && len(body) > 16 && len(unicode) < maxPar2Files:
			// 16 file id, then the name in 16-bit Unicode, which overrides the other.
			units := make([]uint16, 0, (len(body)-16)/2)
			for i := 16; i+1 < len(body); i += 2 {
				units = append(units, binary.LittleEndian.Uint16(body[i:]))
			}
			for len(units) > 0 && units[len(units)-1] == 0 {
				units = units[:len(units)-1]
			}
			unicode[string(body[:16])] = tidy(string(utf16.Decode(units)))
		}
	}
	for id, name := range unicode {
		if i, described := byID[id]; described && name != "" {
			files[i].name = name
		}
	}
	return files
}
