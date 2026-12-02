package bittorrent

import (
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// The description of a torrent, its "info dictionary", is what the infohash is the SHA-1
// of. Whoever has it hands it out to a peer that asks (BEP 9, over the extension protocol
// of BEP 10), in blocks of 16 KiB. It is the one thing in this network that can be held
// against the bytes of a file: it states the SHA-1 of every piece of the content, or for a
// torrent of version 2 a root for each file (info.go).
//
// Reading it takes a connection to the computers of people who share the torrent, each of
// whom sees the user's address ask for that torrent. So it happens only while the user
// allows it (the switch descriptionsField, off as it ships), only for a torrent that is no
// guess of the file, and once: what was read is kept (kept.go).
//
// One connection, as strata holds it:
//
//	> 0x13 "BitTorrent protocol", 8 reserved bytes, the infohash, a peer id      (BEP 3)
//	> the extension handshake: d1:md11:ut_metadatai1ee1:v<n>:strata <version>e   (BEP 10)
//	< the peer's 68 bytes, then its messages, each behind four bytes of its length
//	< its extension handshake: m.ut_metadata is the number it wants requests under,
//	  metadata_size the bytes of the description
//	> a request for the first block: d8:msg_typei0e5:piecei0ee                    (BEP 9)
//	< the block: d8:msg_typei1e5:piecei0e10:total_sizei<bytes>ee and its bytes
//	> a request for the next block, and so on to the last
//
// One block is asked for at a time: a peer sent the requests for two blocks at once may
// answer the first alone.
//
// Of the reserved bytes one bit is set, that of the extension protocol ("reserved_byte[5] &
// 0x10"). Not the bit of the DHT, which asks the peer for a message with its port (BEP 5:
// "Peer receiving a handshake indicating the remote peer supports the DHT should send a
// PORT message"), and not that of the fast extension, under which a peer must say first
// what it has (BEP 6). Nothing else is sent: no interest, no request for content, no
// bitfield, no keep-alive. Whatever else the peer says is read past, bounded. The blocks
// together are believed only once their SHA-1 is the infohash.

const (
	// descriptionsField is the switch with which the user allows reading descriptions
	// from peers; descriptionsLabel is what it is called, also in the conversation.
	descriptionsField = "descriptions"
	descriptionsLabel = "Read what a torrent holds from the people sharing it"

	// maxDialled is the most peers one call connects to, all of them at once. Many peers
	// the DHT names take no connection, and the host waits ten seconds for each: tried a
	// few at a time, those use up a question before a peer that answers is reached. Each
	// peer that is tried sees the user's address. Ten seconds for the connection and
	// peerLongest for what follows are 26; with the walk before it a question stays
	// within its 45.
	maxDialled = 16
	// peerTime is how long a peer has for its next step: from the moment the connection
	// stands to its first block, and from each block to the next.
	peerTime = 8 * time.Second
	// peerLongest bounds one peer's conversation in all: enough for a large description
	// from a good peer. With the walk and the ten seconds an attempt to connect has, a
	// question still ends within its 45.
	peerLongest = 16 * time.Second
	// maxDescription is the largest description read: the most digests a copy may state
	// (sdk.PiecesLimit).
	maxDescription = sdk.PiecesLimit
	// blockLength: "The metadata is handled in blocks of 16KiB (16384 Bytes)" (BEP 9).
	blockLength = 16384
	// maxMessage is the longest message of a peer that is read past: the list of the
	// pieces a peer has, one bit each, of a torrent of sixteen million pieces.
	maxMessage = 2 << 20
	// peerSlack is how much a peer may send beside its description before strata hangs
	// up: its handshakes, the list of what it has, and what it says while it answers.
	peerSlack = 1 << 20
	// ourMetadata is the number strata asks blocks to be sent under.
	ourMetadata = 1

	protocolName = "\x13BitTorrent protocol"
	extended     = 20 // the message of the extension protocol (BEP 10)
)

// peerIDStart is how strata's peer id begins: a dash, two letters for the program, four
// digits for its version and a dash, the form most programs use (BEP 20). The letters are
// SA, for strata: the list of BEP 20 gives that pair to nobody, where ST and st are
// taken. The version is the plugin's own. The
// twelve bytes behind it are drawn for each connection.
var peerIDStart = func() string {
	digits := ""
	for part := range strings.SplitSeq(manifest.Version, ".") {
		digits += part[len(part)-1:]
	}
	return "-SA" + (digits + "0000")[:4] + "-"
}()

// reading is one torrent the DHT showed: the walk that found it, and the peers its
// description may be read from.
type reading struct {
	walk  *walk
	peers []netip.AddrPort // none: it is not read
}

// outcome is what came of asking one peer.
type outcome byte

const (
	gave        outcome = iota // the whole description, and it is the torrent's
	unreachable                // no connection
	hungUp                     // connected, and then nothing or the end before its handshake
	withholds                  // it speaks BitTorrent and hands out no description
	untrue                     // it sent what is not the description, or more than was asked for
	slow                       // its time ran out while the blocks of the description were coming
	outcomes
)

// progress is how far one peer came with a description: the blocks it sent, of how many.
type progress struct{ got, of int }

// peersRest is how long the peers of one torrent are left alone after they were asked for
// its description, whatever came of it: strata's own pace, which no peer asked for. It is
// the pace of the network's programs toward a peer that failed them: Transmission waits a
// quarter of an hour before it connects again to a peer that took no connection, and
// libtorrent waits longer after each failure and gives up after a few tries. strata keeps
// no peer and cannot count for each, so it keeps the longer wait for the torrent. A description that came is kept, and
// its peers are never asked again.
const (
	peersRest      = 15 * time.Minute
	peersRestWords = "a quarter of an hour" // peersRest, as the sentences for people say it
)

// peersWho names the peers of one torrent where a turn at them is kept (sdk.Turn).
func peersWho(hash infohash) string { return "peers " + hash.String() }

// peersResting returns for how much longer the peers of a torrent are left alone.
func (n *network) peersResting(out sdk.Sink, hash infohash) time.Duration {
	wait, err := sdk.Resting(n.host, peersWho(hash))
	if err != nil {
		sdk.Tracef(out, "Whether the peers of %s were asked not long ago cannot be read (%v): they are asked as if not.", hash, err)
		return 0
	}
	return wait
}

// peersPaced is the sentence for peers that are left alone: nobody failed, and nobody
// asked strata to wait.
func peersPaced(hash infohash, wait time.Duration) error {
	return sdk.Paced("the people sharing the torrent %s, which a magnet link of yours names, were asked for its description "+
		"a short while ago and are left alone for another %s: strata asks the peers of one torrent once in %s, as "+
		"BitTorrent programs wait before they connect to a peer again", hash, wait, peersRestWords)
}

// readDescriptions reads the description of each torrent that has peers to ask, from all
// of them at once; the first whole one ends a torrent's turn, and whoever else was being
// asked for it is hung up on. Each description is kept.
func (n *network) readDescriptions(ctx context.Context, out sdk.Sink, jobs []*reading, known *shelf) {
	// A turn at the peers of each torrent, which two calls at one moment cannot both take,
	// before anybody is connected to: the call that does not get it leaves them alone.
	for _, job := range jobs {
		if len(job.peers) == 0 {
			continue
		}
		hash := job.walk.q.hash
		wait, err := sdk.Turn(n.host, peersWho(hash), peersRest)
		if err != nil {
			sdk.Tracef(out, "strata could not note that the peers of %s are asked now (%v): another check may ask them again sooner "+
				"than BitTorrent programs would.", hash, err)
		}
		if wait > 0 {
			job.peers = nil
			out.Failed("", peersPaced(hash, wait))
		}
	}
	type turn struct {
		job  *reading
		peer netip.AddrPort
	}
	// The peers of the torrents in turns, so that one torrent with many does not use up
	// what a call may connect to.
	var turns []turn
	for i := 0; len(turns) < maxDialled; i++ {
		any := false
		for _, job := range jobs {
			if i < len(job.peers) && len(turns) < maxDialled {
				turns, any = append(turns, turn{job, job.peers[i]}), true
			}
		}
		if !any {
			break
		}
	}
	if len(turns) == 0 {
		return
	}
	sdk.Tracef(out, "Reading the description of %s from its peers, as you allowed: %d %s at once, each given %s to connect and %s "+
		"for each answer; nothing of the content is asked for.", plural(len(jobs), "the torrent", "each torrent"), len(turns),
		plural(len(turns), "connection", "connections"), 10*time.Second, peerTime)
	var (
		mu     sync.Mutex
		counts = map[*reading]*[outcomes]int{}
		far    = map[*reading]progress{} // the furthest a peer came whose time ran out
		raw    = map[*reading][]byte{}
		open   = map[*reading][]sdk.Conn{}
		// One context for the peers of each torrent, ended when its description came:
		// an attempt to connect that is still under way is then given up.
		calls  = map[*reading]context.Context{}
		stop   = map[*reading]context.CancelFunc{}
		asking sync.WaitGroup
	)
	for _, job := range jobs {
		counts[job] = new([outcomes]int)
		calls[job], stop[job] = context.WithCancel(ctx)
		defer stop[job]()
	}
	for _, t := range turns {
		asking.Go(func() {
			defer contain(out, dhtSource)
			info, what, came := n.askPeer(calls[t.job], t.job.walk.q.hash, t.peer, func(conn sdk.Conn) bool {
				// A connection that stands is noted, so that it can be ended from here;
				// one that comes after the description did is ended at once.
				mu.Lock()
				defer mu.Unlock()
				if raw[t.job] != nil {
					return false
				}
				open[t.job] = append(open[t.job], conn)
				return true
			})
			mu.Lock()
			defer mu.Unlock()
			if raw[t.job] != nil {
				return // hung up on, since another peer gave the description: not counted
			}
			counts[t.job][what]++
			if what == slow && came.got >= far[t.job].got {
				far[t.job] = came
			}
			if what == gave {
				raw[t.job] = info
				stop[t.job]()
				for _, conn := range open[t.job] {
					conn.Close()
				}
			}
		})
	}
	asking.Wait()
	for _, job := range jobs {
		c, hash := counts[job], job.walk.q.hash
		if len(job.peers) == 0 {
			continue
		}
		sdk.Tracef(out, "< peers of %s: %s", hash, peerWords(c, len(raw[job]), far[job]))
		if raw[job] == nil {
			continue
		}
		d, err := readDescription(raw[job])
		if err != nil {
			sdk.Tracef(out, "The description of %s is not one strata can read: %v.", hash, err)
			continue
		}
		known.put(hash, d)
		n.rememberDescription(out, hash, raw[job])
	}
}

// peerWords says what the peers of one torrent did, in counts: nothing of any peer is
// shown.
func peerWords(c *[outcomes]int, size int, far progress) string {
	var parts []string
	say := func(n int, one, many string) {
		if n > 0 {
			parts = append(parts, strconv.Itoa(n)+" "+plural(n, one, many))
		}
	}
	if c[gave] > 0 {
		parts = append(parts, fmt.Sprintf("one gave the description, %d bytes, which is the one the infohash names", size))
	}
	say(c[unreachable], "took no connection", "took no connection")
	say(c[hungUp], "hung up or said nothing", "hung up or said nothing")
	say(c[withholds], "hands out no description", "hand out no description")
	say(c[untrue], "sent something else than the description asked for", "sent something else than the description asked for")
	if c[slow] > 0 {
		parts = append(parts, fmt.Sprintf("%d %s sending it when the time a peer has was over (%s for each block, %s in all), "+
			"the furthest at %d of its %d blocks", c[slow], plural(c[slow], "was", "were"), peerTime, peerLongest, far.got, far.of))
	}
	if c[gave] == 0 {
		parts = append(parts, "none gave the description (a peer that speaks only uTP, sits behind a router or wants the stream "+
			"encrypted cannot be asked)")
	}
	return strings.Join(parts, "; ") + "."
}

// limited reads from a peer no more than it is allowed in all: a peer that never stops
// sending is hung up on.
type limited struct {
	conn sdk.Conn
	left int64
}

var errTooMuch = errors.New("the peer sent more than strata reads of one")

func (l *limited) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, errTooMuch
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.conn.Read(p)
	l.left -= int64(n)
	return n, err
}

// askPeer holds one conversation with one peer and returns the description, if the peer
// gave all of it and it is the one the infohash names. wanted is told the connection once
// it stands, and says whether the description is still wanted.
func (n *network) askPeer(ctx context.Context, hash infohash, peer netip.AddrPort, wanted func(sdk.Conn) bool) ([]byte, outcome, progress) {
	var came progress
	info, what := n.converse(ctx, hash, peer, wanted, &came)
	return info, what, came
}

// converse is askPeer's conversation; came is told how many blocks the peer sent, of how
// many.
func (n *network) converse(ctx context.Context, hash infohash, peer netip.AddrPort, wanted func(sdk.Conn) bool, came *progress) ([]byte, outcome) {
	conn, err := n.host.Dial(ctx, peer.String(), sdk.Security{Mode: sdk.Plain})
	if err != nil {
		// Also an address that is not out on the internet, which the host refuses: a
		// list of peers names addresses anybody chose.
		return nil, unreachable
	}
	defer conn.Close()
	if !wanted(conn) {
		return nil, hungUp
	}
	connected := n.host.Now()
	if conn.SetDeadline(connected.Add(peerTime)) != nil {
		return nil, hungUp
	}
	hello := make([]byte, 0, 128)
	hello = append(hello, protocolName...)
	hello = append(hello, 0, 0, 0, 0, 0, 0x10, 0, 0)
	hello = append(hello, hash[:]...)
	hello = append(hello, peerIDStart...)
	var drawn [12]byte
	n.host.Random(drawn[:])
	hello = append(hello, drawn[:]...)
	said := "strata " + manifest.Version
	hello = append(hello, message(0, "d1:md11:ut_metadatai"+strconv.Itoa(ourMetadata)+"ee1:v"+strconv.Itoa(len(said))+":"+said+"e")...)
	if _, err := conn.Write(hello); err != nil {
		return nil, hungUp
	}
	from := &limited{conn: conn, left: peerSlack}
	var back [68]byte
	if _, err := io.ReadFull(from, back[:]); err != nil {
		return nil, hungUp
	}
	switch {
	case string(back[:len(protocolName)]) != protocolName:
		return nil, hungUp // whatever answers there, it is no BitTorrent peer in plain text
	case back[25]&0x10 == 0:
		return nil, withholds // no extension protocol
	case infohash(back[28:48]) != hash:
		return nil, untrue
	}

	var (
		size   int      // the bytes of the description, once the peer said
		blocks [][]byte // the blocks that came
		got    int      // how many came, which is also the number of the block asked for
		theirs byte     // the number the peer wants requests under
	)
	for {
		var head [5]byte
		if _, err := io.ReadFull(from, head[:4]); err != nil {
			return nil, ended(from, blocks, got, err)
		}
		length := binary.BigEndian.Uint32(head[:4])
		if length == 0 {
			continue // a keep-alive
		}
		if length > maxMessage {
			return nil, untrue
		}
		if _, err := io.ReadFull(from, head[4:]); err != nil {
			return nil, ended(from, blocks, got, err)
		}
		var sub [1]byte
		if head[4] == extended && length >= 2 {
			if _, err := io.ReadFull(from, sub[:]); err != nil {
				return nil, ended(from, blocks, got, err)
			}
			length--
		}
		rest := int64(length) - 1
		switch {
		case head[4] == extended && sub[0] == 0 && size == 0 && rest <= 64<<10:
			// The peer's extension handshake.
			body := make([]byte, rest)
			if _, err := io.ReadFull(from, body); err != nil {
				return nil, hungUp
			}
			said, _, err := decodeValue(body, maxDepth)
			under, long := said.dict["m"].dict["ut_metadata"].num, said.dict["metadata_size"].num
			switch {
			case err != nil || under < 1 || under > 255 || long < 1:
				// It does not know the extension, or has no description itself yet.
				return nil, withholds
			case long > maxDescription:
				return nil, untrue
			}
			size, theirs = int(long), byte(under)
			blocks = make([][]byte, (size+blockLength-1)/blockLength)
			came.of = len(blocks)
			if _, err := conn.Write(blockRequest(theirs, 0)); err != nil {
				return nil, hungUp
			}
			// Each block comes behind a few bytes that say which it is.
			from.left += int64(size) + int64(len(blocks))*128
		case head[4] == extended && sub[0] == ourMetadata && size > 0 && rest <= blockLength+256:
			body := make([]byte, rest)
			if _, err := io.ReadFull(from, body); err != nil {
				if sdk.ReasonOf(err) == sdk.ReasonTimeout {
					return nil, ended(from, blocks, got, err)
				}
				return nil, untrue
			}
			said, block, err := decodeValue(body, maxDepth)
			if err != nil {
				return nil, untrue
			}
			switch said.dict["msg_type"].num {
			case 1:
			case 2:
				return nil, withholds // a reject: "the peer does not have the piece of metadata that was requested"
			default:
				continue // "an unrecognized message ID MUST be ignored"
			}
			// Which block it is, is the peer's word, so it is held against what was
			// asked for: the block of that number, of the length that block has, in a
			// description of the size first said.
			at, total := said.dict["piece"], said.dict["total_size"]
			want := blockLength
			if got == len(blocks)-1 {
				want = size - blockLength*(len(blocks)-1)
			}
			if at.kind != 'i' || at.num != int64(got) || len(block) != want || total.kind == 'i' && total.num != int64(size) {
				return nil, untrue
			}
			blocks[got] = block
			got++
			came.got = got
			if got < len(blocks) {
				// A peer that sends has peerTime again for its next block, and
				// peerLongest in all.
				now, end := n.host.Now(), connected.Add(peerLongest)
				if !now.Before(end) {
					return nil, slow
				}
				if end.After(now.Add(peerTime)) {
					end = now.Add(peerTime)
				}
				if conn.SetDeadline(end) != nil {
					return nil, slow
				}
				if _, err := conn.Write(blockRequest(theirs, got)); err != nil {
					return nil, withholds
				}
				continue
			}
			whole := make([]byte, 0, size)
			for _, b := range blocks {
				whole = append(whole, b...)
			}
			if sha1.Sum(whole) != hash {
				return nil, untrue // the description of another torrent, or of none
			}
			return whole, gave
		default:
			// A bitfield, a have, a port, its other extensions: read past.
			if _, err := io.CopyN(io.Discard, from, rest); err != nil {
				return nil, ended(from, blocks, got, err)
			}
		}
	}
}

// ended says what a conversation came to that broke off: a peer that sent more than it
// may did not answer what was asked, one whose time ran out after a block had come was
// too slow for the description, one that was asked for blocks and sent no more withholds
// them, and one that never came so far hung up.
func ended(from *limited, blocks [][]byte, got int, err error) outcome {
	switch {
	case from.left <= 0:
		return untrue
	case got > 0 && sdk.ReasonOf(err) == sdk.ReasonTimeout:
		return slow
	case blocks != nil:
		return withholds
	}
	return hungUp
}

// blockRequest writes the request for one block of the description, under the number the peer
// named for such requests.
func blockRequest(under byte, block int) []byte {
	return message(under, "d8:msg_typei0e5:piecei"+strconv.Itoa(block)+"ee")
}

// message writes one message of the extension protocol: four bytes of length, the byte
// 20, the number of the extension, and what is said.
func message(under byte, said string) []byte {
	m := make([]byte, 6, 6+len(said))
	binary.BigEndian.PutUint32(m, uint32(len(said)+2))
	m[4], m[5] = extended, under
	return append(m, said...)
}
