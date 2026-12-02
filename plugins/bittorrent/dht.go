package bittorrent

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// The DHT is a table spread over the programs of everybody who uses BitTorrent (BEP 5):
// each of them is a node with an id, and a node keeps, for the torrents whose infohash
// lies near its id, the addresses of the peers that announced themselves there. Whoever
// looks for the peers of a torrent asks the nodes it knows that are nearest the infohash,
// which answer with what they keep or with nodes nearer still, until nobody nearer is
// left: a walk. strata walks as a node that only asks (krpc.go): it announces nothing,
// answers nothing that reaches it, and is in nobody's table.
//
// What a walk is asked for is not the peers but how many there are: each question says
// "scrape" (BEP 33), and a node that keeps announcements answers with two Bloom filters,
// one of the peers that called themselves seeds and one of the others (bloom.go). A
// torrent of which the filters tell a seed is a copy; the peers' addresses are asked for
// only where the user lets strata read a torrent's description from them (peer.go).
//
// Whom a walk believes. A walk for a torrent with hundreds of seeds can be ended within
// seconds by nodes that stand nearest the infohash under ids of their choosing, name no
// further node and hold no announcement. So a walk keeps two rules, both the network's own:
// it counts among "the eight nearest that answered" only nodes whose id their address
// allows (BEP 42: "Non-compliant nodes also must not be considered to have sent a valid
// response when checking the termination condition of a lookup"), and it takes one node
// of each block of 256 addresses, since such nodes often stand several to a block. Filters
// are taken from the same nodes alone. Every other node is still asked and heard for the
// nodes it names.

var routerKind = sdk.SourceKind{
	Kind: "router",
	Name: "DHT router",
	Summary: "A way into the DHT, the table through which BitTorrent programs find the people sharing a torrent " +
		"without a tracker. strata asks a router for a few members of that table when it keeps none, and then asks " +
		"members, the computers of strangers, how many people announced a torrent your file would be or a magnet " +
		"link of yours names: the router learns that your address is starting out, and each member asked, some " +
		"sixty for a torrent, learns which torrent your address asks about. strata announces nothing and joins no " +
		"torrent. While a router is on, the DHT is also asked in the background, when strata checks your files " +
		"again: its members then learn the same with nobody watching.",
	Fields: []sdk.Field{{
		Key: "address", Label: "Address", Kind: sdk.Text, Required: true,
		Help: "The router's host and port, like router.example.org:6881.",
	}},
	// No router ships: which one strata asks is the user's to choose and enter.
}

const (
	// dhtSource is the source of every copy the DHT shows, for good: a copy is the same
	// copy whichever router strata got in by. No row can have this id: strata gives rows
	// it makes ids of another form.
	dhtSource = "dht"
	// dhtName is what people read for that source (Manifest.SourceWords).
	dhtName = "BitTorrent's DHT"

	// walkWidth: a walk ends when the eight nearest nodes that answered were asked. Eight
	// is the K of BEP 5 ("Each bucket can only hold K nodes, currently eight"), the number
	// of nodes that keep one announcement.
	walkWidth = 8
	// inFlight is how many questions of one walk wait for their answer at once. BEP 33
	// names 3 for the scrapes of a program with hundreds of torrents. Many nodes asked say
	// nothing, so more questions at once end a walk sooner while asking as many nodes. Each
	// node gets one packet either way.
	inFlight = 8
	// answerWait is how long one answer is waited for. A node answers one packet with one
	// packet; BEP 33's "10s timeouts" are for programs that have all day.
	answerWait = 1500 * time.Millisecond
	// walkTime bounds all the walks of one call together, well inside the question's time.
	walkTime = 15 * time.Second
	// maxAsked is the most nodes one walk asks. A walk for an infohash nobody announced may
	// ask all of them.
	maxAsked = 64
	// maxWalks is the most torrents one call walks for, side by side through one socket:
	// a file has two guesses at most, and then its links and what the DHT showed before.
	maxWalks = 8
	// maxRouters is the most routers one call asks for nodes, all at once: one that
	// answers is enough, and a router names one to sixteen nodes.
	maxRouters = 8
	// perAddress is how often one address is written to in one call, whatever its port:
	// once for each torrent, once more where its peers are asked for, and never more than
	// four times. No question is sent twice (BEP 5: "There is no
	// retry").
	perAddress = 4
	// maxListed is the most nodes a walk keeps to choose from, the nearest ones: every
	// answer names up to sixteen.
	maxListed = 256
	// holdersAsked is how many of the nodes that hold announcements are asked a second
	// time, for the peers' addresses (see wantPeers).
	holdersAsked = 8
	// maxPeers is the most peers noted of one torrent's answers, by address, and maxPorts
	// the most ports noted for one address.
	maxPeers = 128
	maxPorts = 32
)

// router is a router row, read.
type router struct {
	row     sdk.Source
	address string // host:port, the host in lower case
}

// readRouter reads the address of a router row: a host and a port.
func readRouter(row sdk.Source) (router, error) {
	typed := strings.ToLower(strings.TrimSpace(row.Values["address"]))
	colon := strings.LastIndexByte(typed, ':')
	if typed == "" {
		return router{}, fmt.Errorf("%w: the row has no address", sdk.ErrNotReady)
	}
	if colon < 1 || strings.ContainsAny(typed, "/ ") {
		return router{}, fmt.Errorf("%w: the address of the row is not a router's address: it is a host and a port, "+
			"like router.example.org:6881", sdk.ErrNotReady)
	}
	if port, err := strconv.Atoi(typed[colon+1:]); err != nil || port < 1 || port > 65535 {
		return router{}, fmt.Errorf("%w: the address of the row ends in no port: it is a host and a port, like "+
			"router.example.org:6881", sdk.ErrNotReady)
	}
	return router{row: row, address: typed}, nil
}

// candidate is one node a walk may ask.
type candidate struct {
	node  dhtNode
	dist  nodeID // the node's id XOR the infohash: smaller is nearer
	state byte
	// seeds and others are the filters the node sent, where it counts; whether they are
	// taken is settled when the walk has ended (tally).
	seeds, others *bloom
}

const (
	fresh    byte = iota // not asked
	flying               // asked, its answer is awaited
	heard                // answered, and counts among the eight nearest
	doubtful             // answered, but its id is not one its address allows, or not the one it was listed under
	spent                // said nothing, answered with an error, could not be written to
)

// walk is the search for the nodes nearest one infohash, and what they said.
type walk struct {
	q                       question
	listed                  []*candidate     // by distance, nearest first
	blocks                  map[[3]byte]bool // the /24 of every listed node
	stage                   byte             // walking, asking, done
	flying                  int              // questions awaiting their answer
	asked, answered, silent int
	errors, refused, spared int
	// holders are the nodes whose filters are taken: of the walkWidth nearest nodes that
	// count, those that sent one. near is how many of those nearest there were.
	holders []*candidate
	near    int
	// uncounted is how many nodes sent a filter that tells of a seed and do not count:
	// their filters are left out (see the top of this file), and the conversation says so.
	// far is how many nodes that count told of a seed from further away than the nearest.
	uncounted, far int
	seeds, others  bloom
	met            map[netip.Addr]*named // the peers nodes named, by address
	order          []netip.Addr          // in the order they were first named
	// wantPeers says that the peers' addresses are wanted where the torrent has a seed:
	// the user allowed reading its description, and none is kept.
	wantPeers bool
	// rested is for how much longer the peers of this torrent are left alone, where the
	// user allowed reading its description and they were asked for it not long ago
	// (peer.go, peersRest).
	rested time.Duration
	cut    bool // its time was over before it ended
}

const (
	walking byte = iota // asking nearer and nearer nodes
	asking              // asking the nodes that hold announcements for the peers
	done
)

// offer puts a node on the walk's list unless it, or another node of its 256 addresses,
// is there already.
func (w *walk) offer(n dhtNode) {
	if w.stage != walking || !n.addr.IsValid() {
		return
	}
	ip := n.addr.Addr().As4()
	block := [3]byte{ip[0], ip[1], ip[2]}
	if w.blocks[block] {
		return
	}
	c := &candidate{node: n}
	for i := range c.dist {
		c.dist[i] = n.id[i] ^ w.q.hash[i]
	}
	at, _ := slices.BinarySearchFunc(w.listed, c, func(a, b *candidate) int { return bytes.Compare(a.dist[:], b.dist[:]) })
	if at == maxListed {
		return
	}
	w.listed = slices.Insert(w.listed, at, c)
	w.blocks[block] = true
	if len(w.listed) > maxListed {
		last := w.listed[maxListed].node.addr.Addr().As4()
		delete(w.blocks, [3]byte{last[0], last[1], last[2]})
		w.listed = w.listed[:maxListed]
	}
}

// awaited is one question that awaits its answer.
type awaited struct {
	to      string    // the address written to, as text
	overdue time.Time // when its answer is given up
	walk    *walk     // nil for a router
	cand    *candidate
	router  *router
}

// dhtCall is everything one call does in the DHT: one socket, one id, its walks.
type dhtCall struct {
	n       *network
	out     sdk.Sink
	conn    sdk.PacketConn
	id      nodeID
	tid     uint16
	walks   []*walk
	waiting map[uint16]*awaited
	written map[netip.Addr]int // how often each address was written to in this call
	end     time.Time

	kept         []knownNode // the nodes strata kept, as far as they are still believed
	routers      []router
	routersAsked bool
	failed       map[string]error // by router row

	good   map[netip.AddrPort]nodeID // nodes that answered and count: kept for the next call
	gone   map[netip.AddrPort]bool   // nodes that were asked and said nothing: no longer kept
	gotIn  bool                      // a node answered a question about a torrent
	wrote  int                       // nodes written to
	stray  int                       // packets that answered nothing strata asked
	broken error                     // the socket failed
}

// next returns a transaction id no other question of this call has.
func (d *dhtCall) next() uint16 {
	d.tid++
	return d.tid
}

// run sends and hears until every walk has ended or the time is over. One goroutine does
// both, in turns: the deadline of Receive is its only clock, set to the moment the next
// answer is overdue.
func (d *dhtCall) run(ctx context.Context) {
	room := make([]byte, sdk.PacketRoom)
	for ctx.Err() == nil && d.broken == nil {
		now := d.n.host.Now()
		d.giveUp(now)
		if !now.Before(d.end) {
			break
		}
		if !d.routersAsked && !d.gotIn {
			// Nobody answered yet. The routers are asked where nothing is kept, or nobody
			// kept is left to ask, or the first eight of them said nothing: then what is
			// kept is taken for gone and left alone.
			switch {
			case d.fresh() == 0 && len(d.waiting) == 0:
				d.askRouters(ctx)
			case d.silent() >= walkWidth:
				sdk.Tracef(d.out, "< DHT: the nodes strata kept said nothing to %d questions and none answered: they are taken for gone.", d.silent())
				d.forget()
				d.kept = nil
				d.askRouters(ctx)
			}
		}
		reached := make([]bool, len(d.walks))
		for i, w := range d.walks {
			reached[i] = w.stage == walking && d.send(ctx, w)
		}
		for i, w := range d.walks {
			d.settle(ctx, w, reached[i])
		}
		if len(d.waiting) == 0 {
			break
		}
		next := d.end
		for _, a := range d.waiting {
			if a.overdue.Before(next) {
				next = a.overdue
			}
		}
		if err := d.conn.SetDeadline(next); err != nil {
			d.broken = err
			break
		}
		n, from, err := d.conn.Receive(room)
		switch {
		case err == nil:
			d.hear(room[:n], from)
		case sdk.ReasonOf(err) != sdk.ReasonTimeout:
			d.broken = err
		}
	}
	// What is still awaited when the time is over, or the call, is given up.
	for _, a := range d.waiting {
		d.lost(a)
	}
	clear(d.waiting)
	for _, w := range d.walks {
		if w.stage != done {
			w.stage, w.cut = done, true
		}
		w.tally()
	}
}

// tally settles whose filters a walk takes: those of the walkWidth nearest nodes that
// count, and nobody else's. Announcements are kept by the nodes nearest a torrent: a
// program announces to the eight nearest that answered its search (BEP 5: "onto the
// responding nodes with IDs closest to the infohash"; libtorrent uses eight), so of the
// nodes whose id fits, the eight nearest hold the announcements. A node further away that tells of seeds is counted in the conversation and makes no copy:
// every node a walk asks learns the infohash, and could otherwise invent a copy of any
// file. To stand among the nearest for a torrent of one's choosing takes an address whose
// id begins as the infohash does, which is what BEP 42 makes costly.
func (w *walk) tally() {
	w.holders, w.near, w.far, w.seeds, w.others = nil, 0, 0, bloom{}, bloom{}
	for _, c := range w.listed { // nearest first
		switch {
		case c.state != heard:
		case w.near == walkWidth:
			if c.seeds != nil && c.seeds.estimate() > 0 {
				w.far++
			}
		default:
			w.near++
			if c.seeds != nil || c.others != nil {
				w.holders = append(w.holders, c)
			}
			if c.seeds != nil {
				w.seeds.join(c.seeds)
			}
			if c.others != nil {
				w.others.join(c.others)
			}
		}
	}
}

// silent counts the nodes that were asked and said nothing.
func (d *dhtCall) silent() (n int) {
	for _, w := range d.walks {
		n += w.silent
	}
	return n
}

// fresh counts the nodes that could still be asked.
func (d *dhtCall) fresh() (n int) {
	for _, w := range d.walks {
		for _, c := range w.listed {
			if c.state == fresh {
				n++
			}
		}
	}
	return n
}

// forget takes every node not yet asked off the walks.
func (d *dhtCall) forget() {
	for _, w := range d.walks {
		for _, c := range w.listed {
			if c.state == fresh {
				c.state = spent
			}
		}
	}
}

// askRouters asks each router once for nodes near strata's own id of this call, which
// says nothing of any torrent. A router is a way in and nothing else: it is never asked
// about a torrent and never kept as a node (BEP 5: "Please do not automatically add
// "router.bittorrent.com" to torrent files or automatically add this node to clients
// routing tables").
func (d *dhtCall) askRouters(ctx context.Context) {
	d.routersAsked = true
	for i := range d.routers {
		r := &d.routers[i]
		tid := d.next()
		sdk.Tracef(d.out, "> %s: which nodes of the DHT do you know? (find_node, as a node that only asks)", r.address)
		if err := d.conn.Send(ctx, r.address, findNodeQuery(d.id, tid, d.id)); err != nil {
			sdk.Tracef(d.out, "< %s: could not be written to (%v)", r.address, err)
			d.failed[r.row.ID] = fmt.Errorf("%w: %s could not be written to: %v", sdk.ErrUnreachable, r.address, err)
			continue
		}
		d.waiting[tid] = &awaited{to: r.address, overdue: d.n.host.Now().Add(answerWait), router: r}
	}
}

// send lets one walk ask whom it can: the nearest nodes not yet asked, until eight that
// count have answered with nobody nearer left to ask. It reports whether the walk has
// reached its end by its own rule: eight counted, or as many nodes asked as a walk asks.
func (d *dhtCall) send(ctx context.Context, w *walk) (reached bool) {
	counted := 0
	for _, c := range w.listed {
		if counted == walkWidth || w.asked == maxAsked {
			return true
		}
		if w.flying == inFlight {
			return false
		}
		switch c.state {
		case heard:
			counted++
		case fresh:
			d.ask(ctx, w, c, true)
		}
	}
	return counted == walkWidth || w.asked == maxAsked
}

// settle ends a walk that has nothing more to ask and nothing to wait for. A walk that
// ran out of nodes before it reached its end waits while any question of the call is
// awaited: what another walk learns, or a router names, it can go on from.
func (d *dhtCall) settle(ctx context.Context, w *walk, reached bool) {
	if w.stage == walking && w.flying == 0 && (reached || len(d.waiting) == 0) {
		w.stage = done
		w.tally()
		if w.wantPeers && w.seeds.estimate() > 0 {
			// A node that implements BEP 33 answers a question with "scrape" with its
			// filters in place of the peers' addresses: so the nodes that hold
			// announcements are asked once more, without it.
			for _, c := range w.holders[:min(len(w.holders), holdersAsked)] {
				if d.ask(ctx, w, c, false) {
					w.stage = asking
				}
			}
		}
	}
	if w.stage == asking && w.flying == 0 {
		w.stage = done
	}
}

// ask sends one node one question about the walk's torrent, and reports whether it left.
// An address the host refuses, because it is not out on the internet, is that node's end.
func (d *dhtCall) ask(ctx context.Context, w *walk, c *candidate, scrape bool) bool {
	ip := c.node.addr.Addr()
	if d.written[ip] >= perAddress {
		if scrape {
			c.state = spent
			w.spared++
		}
		return false
	}
	tid, to := d.next(), c.node.addr.String()
	if err := d.conn.Send(ctx, to, getPeersQuery(d.id, tid, w.q.hash, scrape)); err != nil {
		if scrape {
			c.state = spent
			w.refused++
		}
		return false
	}
	d.written[ip]++
	d.wrote++
	d.waiting[tid] = &awaited{to: to, overdue: d.n.host.Now().Add(answerWait), walk: w, cand: c}
	w.flying++
	if scrape {
		c.state = flying
		w.asked++
	}
	return true
}

// giveUp ends the wait for every answer that is overdue.
func (d *dhtCall) giveUp(now time.Time) {
	for tid, a := range d.waiting {
		if !now.Before(a.overdue) {
			delete(d.waiting, tid)
			d.lost(a)
		}
	}
}

// lost notes that an answer did not come.
func (d *dhtCall) lost(a *awaited) {
	if a.router != nil {
		sdk.Tracef(d.out, "< %s: no answer", a.to)
		d.failed[a.router.row.ID] = fmt.Errorf("%w: %s did not answer", sdk.ErrUnreachable, a.to)
		return
	}
	a.walk.flying--
	if a.cand.state == flying {
		a.cand.state = spent
		a.walk.silent++
		d.gone[a.cand.node.addr] = true
	}
}

// hear takes one packet. It is an answer only if it echoes the transaction id of a
// question that is awaited and comes from the address that question went to: anything
// else is dropped without a word, since a node that was written to may well write back
// unasked (BEP 43 is a draft, and many programs put every asker into their tables). strata
// answers nothing.
func (d *dhtCall) hear(data []byte, from string) {
	p, ok := readPacket(data)
	a := d.waiting[p.tid]
	if !ok || p.kind != 'r' && p.kind != 'e' || a == nil || !a.sentTo(from) {
		d.stray++
		return
	}
	delete(d.waiting, p.tid)
	if a.router != nil {
		if p.kind != 'r' {
			sdk.Tracef(d.out, "< %s: it refuses%s", a.to, refusalWords(p))
			d.failed[a.router.row.ID] = fmt.Errorf("%s refuses to name nodes%s", a.to, refusalWords(p))
			return
		}
		// A router can name one node eight times over.
		distinct := map[netip.AddrPort]bool{}
		for _, n := range p.nodes {
			distinct[n.addr] = true
			d.offer(n)
		}
		told := len(distinct)
		sdk.Tracef(d.out, "< %s: it names %d %s", a.to, told, plural(told, "node", "nodes"))
		if told == 0 {
			d.failed[a.router.row.ID] = fmt.Errorf("%w: %s answered and named no node strata could ask", sdk.ErrUnreachable, a.to)
		}
		return
	}
	w, c := a.walk, a.cand
	w.flying--
	if c.state != flying {
		// The second question, for the peers' addresses.
		if p.kind == 'r' {
			w.meet(p.peers, true)
		}
		return
	}
	if p.kind != 'r' {
		// An error is that node's end, not the walk's (BEP 42 lets a node answer a
		// stranger's id so, though nodes rarely do).
		c.state = spent
		w.errors++
		return
	}
	d.gotIn = true
	w.answered++
	c.state = doubtful
	if p.id == c.node.id && idFits(p.id, c.node.addr.Addr()) {
		c.state = heard
		d.good[c.node.addr] = c.node.id
		c.seeds, c.others = p.seeds, p.others
	} else if p.seeds != nil && p.seeds.estimate() > 0 {
		w.uncounted++
	}
	for _, n := range p.nodes {
		d.offer(n)
	}
	w.meet(p.peers, c.state == heard)
}

// offer hands a node to every walk: what one walk learns, another can start from.
func (d *dhtCall) offer(n dhtNode) {
	for _, w := range d.walks {
		w.offer(n)
	}
}

// named is one peer as nodes named it: an address, and each port some node named for
// it with how many nodes did.
type named struct {
	ports   map[uint16]int
	counted bool // a node that counts named it
}

// meet notes the peers a node named.
func (w *walk) meet(peers []netip.AddrPort, counted bool) {
	for _, p := range peers {
		seen := w.met[p.Addr()]
		if seen == nil {
			if len(w.met) == maxPeers {
				continue
			}
			seen = &named{ports: map[uint16]int{}}
			w.met[p.Addr()], w.order = seen, append(w.order, p.Addr())
		}
		if len(seen.ports) < maxPorts || seen.ports[p.Port()] > 0 {
			seen.ports[p.Port()]++
		}
		seen.counted = seen.counted || counted
	}
}

// toAsk returns the peers of the walk's torrent in the order they are worth asking for
// its description, each at the port most nodes named for it. The peers named by nodes
// that do not count take no connection; of the others, those for whose address nodes
// name one port mostly take one, those with several ports for one address seldom
// do. So first come the peers of nodes that
// count, of them first those with one port, and of those first the ones the filters know
// as seeds, who have all of the description.
func (w *walk) toAsk() []netip.AddrPort {
	type peer struct {
		at    netip.AddrPort
		worth int
	}
	var peers []peer
	for _, addr := range w.order {
		seen := w.met[addr]
		port, votes := uint16(0), 0
		for p, n := range seen.ports {
			if n > votes || n == votes && p < port {
				port, votes = p, n
			}
		}
		worth := 0
		if seen.counted {
			worth += 4
		}
		if len(seen.ports) == 1 {
			worth += 2
		}
		if w.seeds.has(addr) {
			worth++
		}
		peers = append(peers, peer{netip.AddrPortFrom(addr, port), worth})
	}
	slices.SortStableFunc(peers, func(a, b peer) int { return b.worth - a.worth })
	asked := make([]netip.AddrPort, len(peers))
	for i, p := range peers {
		asked[i] = p.at
	}
	return asked
}

// sentTo reports whether a packet from an address answers a question that went to a. A
// node's address is compared as text, in the one spelling the host writes. A router was
// written to by its name, which the host looked up: its answer is known by the
// transaction id, which nobody else was told, and by its port.
func (a *awaited) sentTo(from string) bool {
	if a.router == nil {
		return from == a.to
	}
	if _, err := netip.ParseAddrPort(a.to); err == nil {
		return from == a.to
	}
	return strings.HasSuffix(from, a.to[strings.LastIndexByte(a.to, ':'):])
}

// refusalWords says a node's error in words, as far as it gave any.
func refusalWords(p packet) string {
	if p.kind != 'e' || p.said == "" {
		return ""
	}
	return fmt.Sprintf(": %q (%d)", p.said, p.code)
}

// walkDHT walks the DHT for the torrents of one survey through the routers that are on,
// reads descriptions where the user allows it, and reports one copy for each torrent of
// which the nodes told a seed.
//
//   - Nothing is ever Gone or Nothing here: a walk that finds no announcement says that
//     the nodes it reached hold none now, and announcements fade after half an hour. A
//     copy the DHT showed before and does not show now is not spoken of.
//   - A call that reached nodes and found no copy says so once (sdk.Unsure).
//   - A router that did not answer has failed, as a row; where no node at all answered,
//     the DHT has.
func (n *network) walkDHT(ctx context.Context, out sdk.Sink, rows []sdk.Source, f sdk.File, mine []question, known *shelf) {
	d := &dhtCall{n: n, out: out, waiting: map[uint16]*awaited{}, written: map[netip.Addr]int{},
		failed: map[string]error{}, good: map[netip.AddrPort]nodeID{}, gone: map[netip.AddrPort]bool{}}
	for _, row := range rows {
		r, err := readRouter(row)
		if err != nil {
			out.Failed(row.ID, err)
			continue
		}
		d.routers = append(d.routers, r)
	}
	if len(d.routers) == 0 {
		return
	}
	if len(d.routers) > maxRouters {
		sdk.Tracef(out, "DHT: %d routers are not asked: one survey asks %d at most, and one that answers is enough.",
			len(d.routers)-maxRouters, maxRouters)
		d.routers = d.routers[:maxRouters]
	}
	if len(mine) > maxWalks {
		sdk.Tracef(out, "DHT: %d torrents are not asked about: one survey walks the DHT for %d at most.", len(mine)-maxWalks, maxWalks)
		mine = mine[:maxWalks]
	}
	allowed := n.host.Settings().Values[descriptionsField] == "true"
	for _, q := range mine {
		w := &walk{q: q, blocks: map[[3]byte]bool{}, met: map[netip.Addr]*named{}}
		// A guess that is found is the file by its name already: its description would say
		// nothing new. A description that is kept is not read again.
		if !q.own && allowed && known.of(out, q.hash) == nil {
			// Peers that were asked for it not long ago are left alone, and then the nodes
			// are not asked for their addresses either.
			w.rested = n.peersResting(out, q.hash)
			w.wantPeers = w.rested == 0
		}
		d.walks = append(d.walks, w)
	}

	conn, err := n.host.Packets()
	if err != nil {
		out.Failed(dhtSource, fmt.Errorf("%w: the DHT cannot be asked: %v", sdk.ErrUnreachable, err))
		return
	}
	d.conn = conn
	// What a node must not guess is drawn here, for this call alone: the id strata asks
	// under, and where its transaction ids begin. Nothing of it is kept or shown.
	var drawn [len(nodeID{}) + 2]byte
	n.host.Random(drawn[:])
	copy(d.id[:], drawn[:])
	d.tid = uint16(drawn[20])<<8 | uint16(drawn[21])
	d.kept = n.recallNodes(out)
	for _, node := range d.kept {
		d.offer(node.dhtNode)
	}
	from := "from the routers, since strata keeps no node of it"
	if len(d.kept) > 0 {
		from = fmt.Sprintf("from %d %s strata kept", len(d.kept), plural(len(d.kept), "node", "nodes"))
	}
	for _, w := range d.walks {
		sdk.Tracef(out, "> DHT: who announced %s? (get_peers with scrape, as a node that only asks)", w.q.hash)
	}
	sdk.Tracef(out, "Walking the DHT for %d %s, %s: each answer is waited for %s, all of it for %s at most.", len(d.walks),
		plural(len(d.walks), "torrent", "torrents"), from, answerWait, walkTime)
	d.end = n.host.Now().Add(walkTime)
	d.run(ctx)
	if err := conn.Close(); err != nil && d.broken == nil {
		d.broken = err
	}
	if ctx.Err() != nil {
		return
	}
	n.rememberNodes(out, d.kept, d.good, d.gone)

	for id, err := range d.failed {
		out.Failed(id, err)
	}
	switch {
	case d.broken != nil:
		out.Failed(dhtSource, fmt.Errorf("the DHT could not be asked to its end: %v", d.broken))
		return
	case !d.gotIn && d.wrote > 0:
		// Routers named nodes, or nodes were kept, and none of them answered.
		sdk.Tracef(out, "< DHT: no node answered, to %d %s", d.wrote, plural(d.wrote, "question", "questions"))
		out.Failed(dhtSource, fmt.Errorf("%w: no node of the DHT answered, to %d %s; another router under Networks "+
			"may name nodes that do", sdk.ErrUnreachable, d.wrote, plural(d.wrote, "question", "questions")))
		return
	case !d.gotIn && len(d.failed) < len(d.routers):
		out.Failed(dhtSource, fmt.Errorf("%w: the routers named no node of the DHT that strata may write to; another "+
			"router under Networks may", sdk.ErrUnreachable))
		return
	case !d.gotIn:
		// No router answered: each row has failed above, and says what is wrong with it.
		return
	}
	if d.stray > 0 {
		sdk.Tracef(out, "DHT: %d %s that answered nothing strata asked %s dropped.", d.stray, plural(d.stray, "packet", "packets"),
			plural(d.stray, "was", "were"))
	}

	found, unread := 0, 0
	var jobs []*reading
	for _, w := range d.walks {
		seeds, others := w.seeds.estimate(), w.others.estimate()
		sdk.Tracef(out, "< DHT: %s: %s", w.q.hash, w.words(seeds, others))
		if seeds == 0 {
			continue
		}
		job := &reading{walk: w}
		jobs = append(jobs, job)
		switch {
		case w.q.own || known.of(out, w.q.hash) != nil:
		case !allowed:
			unread++
		case w.rested > 0:
			out.Failed("", peersPaced(w.q.hash, w.rested))
		case len(w.met) == 0:
			sdk.Tracef(out, "DHT: %s: no node named a peer to read the description from.", w.q.hash)
		default:
			job.peers = w.toAsk()
		}
	}
	if unread > 0 {
		sdk.Tracef(out, "DHT: whether %s your file is not known: only the description of a torrent says what is in it, and strata "+
			"reads one from the people sharing the torrent only if you allow it (%q, in the settings of BitTorrent).",
			plural(unread, "that torrent is", "those torrents are"), descriptionsLabel)
	}
	n.readDescriptions(ctx, out, jobs, known)
	if ctx.Err() != nil {
		return
	}
	for _, job := range jobs {
		w := job.walk
		seeds, others := w.seeds.estimate(), w.others.estimate()
		// No Copies: the DHT counts nobody. What the filters give is an estimate, and it is
		// said as one, once, where people read who holds the copy.
		s := sdk.Sighting{Source: dhtSource, Locator: w.q.hash.locator(), Via: w.q.via,
			Holder: fmt.Sprintf("%s: about %d %s and %d other %s announced it there, an estimate from what the nodes asked keep",
				dhtName, seeds, plural(seeds, "seed", "seeds"), others, plural(others, "peer", "peers")),
			Names: w.q.hash.name(), Proof: sdk.Addressed}
		if !w.q.own {
			known.state(out, &s, w.q.hash, f.Size)
		}
		out.Found(s)
		found++
	}
	if found == 0 {
		// Nodes were reached and told of no seed: that is no "no" about the file, and no
		// end of a copy seen before.
		sdk.Unsure(out, dhtSource)
	}
}

// words says in a line what a walk came to.
func (w *walk) words(seeds, others int) string {
	said := fmt.Sprintf("asked %d %s, %d answered", w.asked, plural(w.asked, "node", "nodes"), w.answered)
	if w.errors > 0 {
		said += fmt.Sprintf(", %d with an error", w.errors)
	}
	if w.refused > 0 {
		said += fmt.Sprintf(", %d %s not out on the internet and not written to", w.refused, plural(w.refused, "address was", "addresses were"))
	}
	if w.spared > 0 {
		said += fmt.Sprintf(", %d left alone for having been asked %d times in this survey", w.spared, perAddress)
	}
	if w.cut {
		said += ", and the time for it was over before the walk ended"
	}
	nearest := fmt.Sprintf("the %d nearest %s", w.near, plural(w.near, "node whose id fits its address", "nodes whose id fits their address"))
	switch {
	case w.near == 0:
		return said + "; no node whose id fits its address answered, so none is asked what it holds." + w.uncountedWords()
	case len(w.holders) == 0:
		return said + fmt.Sprintf("; none of %s holds an announcement of it.", nearest) + w.uncountedWords()
	case seeds == 0:
		return said + fmt.Sprintf("; of %s, %d %s announcements of it: about %d %s, none of them a seed, so nobody is known to have all of it.",
			nearest, len(w.holders), plural(len(w.holders), "holds", "hold"), others, plural(others, "peer", "peers")) + w.uncountedWords()
	}
	return said + fmt.Sprintf("; of %s, %d %s announcements of it: about %d %s and %d other %s (estimates).", nearest, len(w.holders),
		plural(len(w.holders), "holds", "hold"), seeds, plural(seeds, "seed", "seeds"), others, plural(others, "peer", "peers")) + w.uncountedWords()
}

// uncountedWords says that nodes which do not count told of seeds too. A torrent that
// was announced to such nodes alone shows no copy, and the conversation is where that is
// seen.
func (w *walk) uncountedWords() string {
	said := ""
	if w.far > 0 {
		said = fmt.Sprintf(" %d %s further away %s of seeds and %s not counted: announcements are kept by the nodes nearest a torrent.",
			w.far, plural(w.far, "node", "nodes"), plural(w.far, "tells", "tell"), plural(w.far, "is", "are"))
	}
	if w.uncounted == 0 {
		return said
	}
	return said + fmt.Sprintf(" %d more %s of seeds and %s not counted: the id %s under is not one %s (BEP 42).", w.uncounted,
		plural(w.uncounted, "node tells", "nodes tell"), plural(w.uncounted, "is", "are"),
		plural(w.uncounted, "it answers", "they answer"), plural(w.uncounted, "its address allows", "their addresses allow"))
}

// checkRouters sends every router one ping, as a node that only asks, through one socket.
// Any answer that is one passes; a router that says nothing has failed as unreachable.
func (n *network) checkRouters(ctx context.Context, out sdk.Sink, rows []sdk.Source) {
	var routers []router
	for _, row := range rows {
		r, err := readRouter(row)
		if err != nil {
			out.Failed(row.ID, err)
			continue
		}
		routers = append(routers, r)
	}
	if len(routers) == 0 {
		return
	}
	conn, err := n.host.Packets()
	if err != nil {
		for _, r := range routers {
			out.Failed(r.row.ID, fmt.Errorf("%w: the DHT cannot be asked: %v", sdk.ErrUnreachable, err))
		}
		return
	}
	defer conn.Close()
	var drawn [len(nodeID{}) + 2]byte
	n.host.Random(drawn[:])
	d := &dhtCall{n: n, out: out, conn: conn, tid: uint16(drawn[20])<<8 | uint16(drawn[21]), waiting: map[uint16]*awaited{}}
	copy(d.id[:], drawn[:])
	for i := range routers {
		r := &routers[i]
		tid := d.next()
		sdk.Tracef(out, "> %s: are you there? (ping, as a node that only asks)", r.address)
		if err := conn.Send(ctx, r.address, pingQuery(d.id, tid)); err != nil {
			sdk.Tracef(out, "< %s: could not be written to (%v)", r.address, err)
			out.Failed(r.row.ID, fmt.Errorf("%w: %s could not be written to: %v", sdk.ErrUnreachable, r.address, err))
			continue
		}
		d.waiting[tid] = &awaited{to: r.address, router: r}
	}
	room := make([]byte, sdk.PacketRoom)
	if err := conn.SetDeadline(n.host.Now().Add(answerWait)); err != nil {
		// Without a deadline no answer can be waited for: every router that was written to
		// has failed, since nothing says that it is there.
		for _, a := range d.waiting {
			out.Failed(a.router.row.ID, fmt.Errorf("the answer of %s could not be waited for: %v", a.to, err))
		}
		return
	}
	for len(d.waiting) > 0 && ctx.Err() == nil {
		size, from, err := conn.Receive(room)
		if err != nil {
			break // the time for answers is over
		}
		p, ok := readPacket(room[:size])
		a := d.waiting[p.tid]
		if !ok || p.kind != 'r' && p.kind != 'e' || a == nil || !a.sentTo(from) {
			continue
		}
		delete(d.waiting, p.tid)
		if p.kind != 'r' {
			sdk.Tracef(out, "< %s: it refuses%s", a.to, refusalWords(p))
			out.Failed(a.router.row.ID, fmt.Errorf("%s answers a ping with a refusal%s", a.to, refusalWords(p)))
			continue
		}
		sdk.Tracef(out, "< %s: it answers as a node of the DHT does.", a.to)
	}
	for _, a := range d.waiting {
		sdk.Tracef(out, "< %s: no answer", a.to)
		out.Failed(a.router.row.ID, fmt.Errorf("%w: %s did not answer a ping within %s; it may be no router of the DHT, or "+
			"out of service", sdk.ErrUnreachable, a.to, answerWait))
	}
}
