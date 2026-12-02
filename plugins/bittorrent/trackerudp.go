package bittorrent

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// A tracker whose address begins udp:// is asked by single packets (BEP 15,
// www.bittorrent.org/beps/bep_0015.html), two each way:
//
//	> 0x41727101980 (8 bytes), action 0 "connect" (4), a transaction id (4)
//	< action 0, the transaction id, a connection id (8)
//	> the connection id, action 2 "scrape", a transaction id, 20 bytes for each infohash
//	< action 2, the transaction id, and for each infohash in the order asked:
//	  seeders, completed, leechers (4 bytes each)
//	< action 3, the transaction id, words: the tracker's refusal, in place of either answer
//
// The connection id shows the tracker that the asker's address is its own ("A client can
// use a connection ID until one minute after it has received it"); strata asks for one in
// every call and keeps none. It never sends action 1, the announce.
//
// What the numbers are worth is what a tracker's are over http:
// seeders are the peers that told the tracker they have all of a torrent. One thing
// differs: the answer has three numbers for every torrent asked about and no way to say
// "not known", so a torrent nobody announced reads as one nobody has, and since each
// torrent has its place in the answer, none can have been left unread.
const (
	// udpWait is how long each of the two answers is waited for: the BEP's own time
	// before a first retransmission ("If a response is not received after 15 * 2 ^ n
	// seconds, the client should retransmit the request, where n starts at 0"). strata
	// sends nothing twice: a second try would wait thirty seconds more, and both steps
	// at their longest are thirty already, of the 45 a question has.
	udpWait = 15 * time.Second
	// udpMagic begins a connect: "0x41727101980 // magic constant".
	udpMagic = 0x41727101980
	// "Up to about 74 torrents can be scraped at once." One request holds maxScrape, 40.
	udpConnect, udpScrape, udpError = 0, 2, 3
)

// readUDPTracker reads the address of a UDP tracker: a host and a port. Whatever stands
// behind them, a path or a key, is never sent: BEP 15 has no place for it.
func readUDPTracker(row sdk.Source, host, port string) (tracker, error) {
	if port == "" {
		return tracker{}, fmt.Errorf("%w: the address of the row names no port: a UDP tracker is asked at a host and a port, "+
			"like udp://tracker.example.org:1337/announce", sdk.ErrNotReady)
	}
	at := strings.ToLower(host) + ":" + port
	if strings.Contains(host, ":") {
		at = "[" + strings.ToLower(host) + "]:" + port
	}
	return tracker{row: row, host: at, shown: "udp://" + at, udp: true}, nil
}

// udpExchange sends one packet and returns what follows the eight bytes of the answer to
// it: the one that carries the action asked for and the transaction id drawn for it. A
// packet under another transaction id answers nothing and is waited past; the socket
// hears nobody but the tracker it wrote to.
func (n *network) udpExchange(ctx context.Context, conn sdk.PacketConn, t tracker, head []byte, action uint32, rest []byte) ([]byte, error) {
	var tid [4]byte
	n.host.Random(tid[:])
	packet := binary.BigEndian.AppendUint32(head, action)
	packet = append(append(packet, tid[:]...), rest...)
	if err := conn.Send(ctx, t.host, packet); err != nil {
		return nil, fmt.Errorf("%w: %s could not be written to: %v", sdk.ErrUnreachable, t.host, err)
	}
	if err := conn.SetDeadline(n.host.Now().Add(udpWait)); err != nil {
		return nil, fmt.Errorf("the answer of %s could not be waited for: %v", t.host, err)
	}
	room := make([]byte, sdk.PacketRoom)
	for {
		size, _, err := conn.Receive(room)
		switch {
		case err != nil && sdk.ReasonOf(err) == sdk.ReasonTimeout:
			return nil, fmt.Errorf("%w: %s did not answer within %s; it may be no UDP tracker, or out of service", sdk.ErrUnreachable, t.host, udpWait)
		case err != nil:
			return nil, fmt.Errorf("%w: the answer of %s could not be read: %v", sdk.ErrUnreachable, t.host, err)
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case size < 8 || string(room[4:8]) != string(tid[:]):
			continue // "Check whether the transaction ID is equal to the one you chose."
		}
		switch got := binary.BigEndian.Uint32(room[:4]); got {
		case action:
			return append([]byte(nil), room[8:size]...), nil
		case udpError:
			return nil, fmt.Errorf("%s refuses the question: %q", t.host, tidy(string(room[8:size]), 200))
		default:
			return nil, fmt.Errorf("%s answered something else than it was asked (action %d for %d): it may be no UDP tracker", t.host, got, action)
		}
	}
}

// connectUDP opens the socket of one call to one UDP tracker and asks for a connection
// id. The socket is this row's own, opened here and closed by the caller before the call
// returns: the walk through the DHT has another, and its own clock.
func (n *network) connectUDP(ctx context.Context, out sdk.Sink, t tracker) (sdk.PacketConn, []byte, error) {
	conn, err := n.host.Packets()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %s cannot be asked: %v", sdk.ErrUnreachable, t.host, err)
	}
	sdk.Tracef(out, "> %s: connect (BEP 15)", t.shown)
	id, err := n.udpExchange(ctx, conn, t, binary.BigEndian.AppendUint64(nil, udpMagic), udpConnect, nil)
	if err == nil && len(id) < 8 {
		err = fmt.Errorf("%s sent an answer cut short: %d bytes where a connection id has 8", t.host, len(id))
	}
	if err != nil {
		conn.Close()
		sdk.Tracef(out, "< %s: no connection id (%v)", t.host, err)
		return nil, nil, err
	}
	sdk.Tracef(out, "< %s: connected", t.host)
	return conn, id[:8], nil
}

// scrapeUDP asks a UDP tracker about torrents, all in one packet, and returns what it
// said about each.
func (n *network) scrapeUDP(ctx context.Context, out sdk.Sink, t tracker, hashes []infohash) (map[infohash]answer, error) {
	conn, id, err := n.connectUDP(ctx, out, t)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	asked, shown := make([]byte, 0, len(hashes)*len(infohash{})), make([]string, len(hashes))
	for i, hash := range hashes {
		asked, shown[i] = append(asked, hash[:]...), "info_hash="+hash.String()
	}
	sdk.Tracef(out, "> %s: scrape %s", t.shown, strings.Join(shown, "&"))
	numbers, err := n.udpExchange(ctx, conn, t, id, udpScrape, asked)
	if err == nil && len(numbers) < 12*len(hashes) {
		err = fmt.Errorf("%s sent an answer cut short: %d bytes where %d torrents take %d", t.host, len(numbers), len(hashes), 12*len(hashes))
	}
	if err != nil {
		sdk.Tracef(out, "< %s: no answer to the scrape (%v)", t.host, err)
		return nil, err
	}
	now := n.host.Now()
	said := map[infohash]answer{}
	for i, hash := range hashes {
		// seeders, completed, leechers: how often a torrent was fetched is told to nobody.
		at := numbers[12*i:]
		a := answer{listed: true, at: now, until: now,
			complete: int(min(binary.BigEndian.Uint32(at), 1<<31-1)), incomplete: int(min(binary.BigEndian.Uint32(at[8:]), 1<<31-1))}
		said[hash] = a
		sdk.Tracef(out, "< %s: %s: %s", t.host, hash, a.words())
	}
	return said, nil
}

// checkUDP sends a UDP tracker one connect: a connection id shows that the address is a
// tracker's, and nothing is asked about any torrent.
func (n *network) checkUDP(ctx context.Context, out sdk.Sink, t tracker) error {
	conn, _, err := n.connectUDP(ctx, out, t)
	if err != nil {
		return err
	}
	if err := conn.Close(); err != nil {
		return fmt.Errorf("the socket for %s could not be closed: %v", t.host, err)
	}
	sdk.Tracef(out, "%s answers as a UDP tracker does: it gave a connection id.", t.host)
	return nil
}
