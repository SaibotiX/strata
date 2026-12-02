package kad

// One question at the table of nodes: get in, walk toward the nodes whose ids are nearest
// the target, and ask those that are near enough what is published under it. All of it
// through one socket, opened for the call and closed before it returns, on the one
// goroutine the core called: it sends, then waits for the next packet until the moment
// the nearest answer is overdue. That deadline is the only clock.
//
// strata asks and never answers. A node that was written to may write back unasked (a
// hello, a ping of its own): whatever is no answer to a question put to that very address
// is dropped without a word. Nothing sent here carries an id of the asker, and nothing
// enters strata into anybody's table.

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// How much one question asks. A node counts what one internet address sends it in a
// minute and bans the address, with every program behind it, at five times its limit; the
// limits are not meant for normal use to come near. So every address is written to once for each kind of request in a question,
// and never a second time where it stays silent; before each request the turn at that
// address is taken (pace.go). One node may get one lookup more: see widen.
const (
	// alpha is how many lookups are in flight at once: eMule's value of 3 (aMule has raised
	// it to 5).
	alpha = 3
	// overdue is how long an answer is waited for. aMule has no clock for one node; it goes
	// on once nothing came for three seconds. A node's search answer comes in several
	// packets: it is over once nothing came from that node for this long.
	overdue = 3 * time.Second
	// maxLookups bounds the nodes one question sends a lookup. aMule has no such bound;
	// it begins a search with the 50 contacts of its table nearest the target, in case
	// some are dead. A walk here asks no more than that many.
	maxLookups = 50
	// maxSearches bounds the nodes one question sends its search request: a publisher
	// stores what it publishes at ten nodes, so the ten nearest that answer hold what
	// there is.
	maxSearches = 10
	// maxEntries is the most entries taken of one node's answer: a node sends 300 at most,
	// in packets of up to 50.
	maxEntries = 300
	// maxDoors bounds the nodes one question sends a bootstrap request, the user's rows
	// first: aMule tries one such node every two seconds while its table is empty, which
	// is as many in the time taken here.
	maxDoors = 12
	// maxBootstrap is the most nodes taken of one answer to a bootstrap request: a node
	// names twenty at most.
	maxBootstrap = 20
	// silentStart is after how many lookups without any answer a question stops trusting
	// the nodes it kept and gets in through its rows again: two rounds.
	silentStart = 2 * alpha
	// askFor is how long into a question a lookup is still sent, and gatherFor how long
	// answers are gathered: aMule asks for 25 seconds and listens 15 more. Both fit the 45 seconds a question has.
	askFor    = 25 * time.Second
	gatherFor = 40 * time.Second
)

// node is one node of Kad as a question knows it.
type node struct {
	contact
	far   id   // how far its id is from the target
	named bool // a list or a node of a row named it: worth keeping though not yet asked

	lookedUp time.Time // when it was sent a lookup; zero if not
	due      time.Time // when its answer to that is overdue
	answered bool      // it answered the lookup, or a bootstrap request
	silent   bool      // it was asked and said nothing, or what it said could not be read
	refused  bool      // the host does not write to its address
	rested   bool      // it was asked less than a minute ago and is left alone
	searched time.Time // when it was sent the search request; zero if not
	widening bool      // it is asked for more nodes a second time, and that is in flight

	// to is what the node is written to at, where that is not its address as a number:
	// the node of a row the user typed by name, which the host looks up.
	to string
}

// written is the address a node is written to.
func (c *node) written() string {
	if c.to != "" {
		return c.to
	}
	return c.addr.String()
}

// door is an address that is sent a bootstrap request: the node of a row, or one node of
// a list that is a bootstrap edition.
type door struct {
	to   string         // "host:port", as it is written to and shown
	addr netip.AddrPort // the same as a number; not valid for a row typed by name
	row  string         // the row it belongs to
	// same are the rows whose requests went to the address this one's went to: two names
	// for one node. Its answer is theirs too.
	same []*door
	list *edition
	nth  int // which of its list's nodes it is, in the order they are tried
	due  time.Time
}

// edition is a list that is a bootstrap edition, while its nodes are tried.
type edition struct {
	row      listRow
	tried    int
	answered bool
}

// hearing is one node whose search answer is being gathered.
type hearing struct {
	until   time.Time // when it is given up, or taken as done
	packets int
	entries int
}

// question is what a walk is for.
type question struct {
	target  id
	about   string // what the target is, for the trace: "the file's hash"
	request []byte // the search request, the same to every node
	kind    string // which kind of request that is for a node's count (pace.go)
	ask     string // the request in words
}

// session is one call at the table of nodes.
type session struct {
	n     *network
	ctx   context.Context
	out   sdk.Sink
	conn  sdk.PacketConn
	buf   []byte
	began time.Time

	target id
	table  table
	lists  []listRow
	rows   []nodeRow
	// entered says the rows were asked in this call: they are asked once.
	entered bool
	// read are the lists this call fetched and could read, for the one that led nowhere.
	read []listRow
	// await is how long a call beside this one, which took the turn at a way in moments
	// ago, may still take to keep what it learns (share, pace.go).
	await time.Duration
	// unkept says the store took no turn, which is said once.
	unkept bool
	// inside says this call noted that it is getting in (entering, pace.go).
	inside bool
	// widened says the one lookup for more nodes was sent.
	widened bool

	nodes   map[netip.Addr]*node // one id for one address
	flying  map[string]*node     // lookups in flight, by the address as Receive writes it
	knocks  map[string]*door     // bootstrap requests in flight
	gather  map[string]*hearing  // search answers being gathered
	entries []entry              // what the search gathered

	// broken is why the call cannot go on: the socket failed, or nothing can be sent.
	broken error

	lookups, answers int // lookups sent, and answered
	refused, rested  int // nodes the host does not write to; nodes left alone for a minute
	odd              int // answers that could not be read
	searches, said   int // nodes sent the search request, and those that answered it
	packets, cut     int // packets of search answers, and those that broke off
	stalls           int // rounds of lookups nobody answered, as far as they were said
	restedAtSearch   int // nodes near enough that were asked the same within the minute
}

// begin reads the rows and the table and opens the socket of one call. It returns no
// session where nothing can be asked: with an error where no way in is there at all, and
// with none where every row was reported as unusable.
func (n *network) begin(ctx context.Context, out sdk.Sink, target id) (*session, error) {
	s := &session{n: n, ctx: ctx, out: out, began: n.host.Now(), target: target,
		nodes: map[netip.Addr]*node{}, flying: map[string]*node{}, knocks: map[string]*door{}, gather: map[string]*hearing{}}
	var any bool
	s.lists, s.rows, any = n.rows(out)
	s.table = n.recall(out)
	for ip, k := range s.table.nodes {
		s.nodes[ip] = &node{contact: k.contact, far: distance(k.id, target)}
	}
	switch {
	case len(s.nodes) > 0:
		sdk.Tracef(out, "strata keeps %s of Kad to start from.", plural(len(s.nodes), "node", "nodes"))
	case len(s.lists)+len(s.rows) > 0:
		if !s.table.unread {
			sdk.Tracef(out, "strata keeps no node of Kad yet.")
		}
	case any:
		return nil, nil
	default:
		return nil, fmt.Errorf("%w: no way into Kad is switched on; add the web address of a list of nodes (a nodes.dat), "+
			"or a node you know, or switch one on", sdk.ErrNotReady)
	}
	conn, err := n.host.Packets()
	if err != nil {
		return nil, err
	}
	s.conn, s.buf = conn, make([]byte, sdk.PacketRoom)
	return s, nil
}

// end closes the socket and keeps what the call learned.
func (s *session) end() {
	s.conn.Close()
	s.n.keep(s.out, s)
}

// touched says whether the call learned anything worth keeping.
func (s *session) touched() bool {
	for _, c := range s.nodes {
		if c.answered || c.silent || c.refused || c.named || !c.lookedUp.IsZero() {
			return true
		}
	}
	return false
}

// walk puts one question: the lookup, then the search at the nodes near enough.
func (s *session) walk(q question) {
	if len(s.nodes) == 0 {
		s.enter(true)
	}
	said := false
	for s.live() {
		s.fill()
		if s.lookups > 0 && !said {
			said = true
			sdk.Tracef(s.out, "> the nodes nearest %s, %d at a time and each one once: which nodes do you know nearer to it?", q.about, alpha)
		}
		if len(s.flying) > 0 {
			s.hear(s.nextDue())
			continue
		}
		// Nobody is in flight and nobody is left to ask. Where the two nearest nodes
		// said nothing, one that answered is asked for more, once.
		if s.widen() {
			continue
		}
		// Where no node answered at all, the nodes strata kept are gone: it gets in
		// through its rows, once.
		if s.answers > 0 || s.lookups == 0 || s.entered || len(s.lists)+len(s.rows) == 0 || !s.mayAsk() {
			break
		}
		sdk.Tracef(s.out, "< none of the %s asked answered: strata gets in through the rows again", plural(s.lookups, "node it kept and", "nodes it kept and"))
		s.enter(true)
	}
	switch {
	case s.lookups > 0:
		sdk.Tracef(s.out, "< %s", s.lookedUp())
	case s.rested > 0 && s.live():
		sdk.Tracef(s.out, "Every one of the %s strata would ask was asked less than a minute ago and is left alone: "+
			"a node allows one internet address only so many questions a minute. Nothing was asked.", plural(s.rested, "node", "nodes"))
	}
	if s.live() {
		s.search(q)
	}
}

// live says whether the call can go on.
func (s *session) live() bool { return s.broken == nil && s.ctx.Err() == nil }

// mayAsk says whether a lookup may still be sent: late in a question nobody new is begun
// with, so that the answers of those already asked can be gathered.
func (s *session) mayAsk() bool { return s.n.host.Now().Sub(s.began) < askFor }

// fill sends lookups until alpha are in flight or nobody is left to ask.
func (s *session) fill() {
	for len(s.flying) < alpha && s.lookups < maxLookups && s.live() && s.mayAsk() {
		if s.answers == 0 && !s.entered && len(s.lists)+len(s.rows) > 0 && s.lookups >= silentStart {
			return // the kept nodes say nothing: let those in flight run out, then get in anew
		}
		c := s.next()
		if c == nil {
			return
		}
		if s.turn(askLookup, c.addr.Addr()) > 0 {
			c.rested = true
			s.rested++
			continue
		}
		if !s.send(c, lookupRequest(s.target, c.id, findValue)) {
			continue
		}
		now := s.n.host.Now()
		c.lookedUp, c.due = now, now.Add(overdue)
		s.flying[c.addr.String()] = c
		s.lookups++
	}
}

// widen asks one node that answered for eleven nodes in place of two, once in a question
// and only where, at the end of the walk, the two nearest nodes that were asked said
// nothing. aMule does so: with answers limited to two contacts, the closest live node may
// not have been found, since the two named can be the dead ones. Every node near the target then names the same
// two that are gone, and those behind them, where a publisher stored, are never named.
// aMule waits until it tried six nodes; a walk here asks fewer, so the two silent nodes
// and one that answered are enough. It is the one case in which an address gets a second
// request of one kind in a question: a node allows ten lookups a minute.
func (s *session) widen() bool {
	if s.widened || !s.live() || !s.mayAsk() {
		return false
	}
	var tried []*node
	for _, c := range s.nodes {
		if !c.lookedUp.IsZero() {
			tried = append(tried, c)
		}
	}
	slices.SortFunc(tried, func(a, b *node) int {
		if closer(a, b) {
			return -1
		}
		return 1
	})
	if len(tried) < 3 || tried[0].answered || tried[1].answered {
		return false
	}
	for _, c := range tried[findValue:] {
		if !c.answered {
			continue
		}
		s.widened = true
		if !s.send(c, lookupRequest(s.target, c.id, findMore)) {
			return false
		}
		sdk.Tracef(s.out, "> the nearest node that answered, since the two nearest of all did not: which eleven nodes do you know nearest to it?")
		c.widening, c.due = true, s.n.host.Now().Add(overdue)
		s.flying[c.addr.String()] = c
		return true
	}
	return false
}

// next returns the node to send the next lookup: the nearest one not yet asked. Once
// alpha nodes have answered or are still to answer, a node further off than the alpha-th
// of them is asked only if it is near enough to be asked the search itself: the walk has
// arrived there, and the nodes far behind it know nothing nearer. Where one of those in
// flight then stays silent, the next nearest gets its turn.
func (s *session) next() *node {
	var front []id
	for _, c := range s.nodes {
		if !c.lookedUp.IsZero() && !c.silent {
			front = append(front, c.far)
		}
	}
	slices.SortFunc(front, func(a, b id) int { return bytes.Compare(a[:], b[:]) })
	var best *node
	for _, c := range s.nodes {
		if !c.lookedUp.IsZero() || c.refused || c.rested {
			continue
		}
		if len(front) >= alpha && !c.far.near() && bytes.Compare(c.far[:], front[alpha-1][:]) > 0 {
			continue
		}
		if best == nil || closer(c, best) {
			best = c
		}
	}
	return best
}

// closer orders nodes by their distance from the target, and nodes of one id by address.
func closer(a, b *node) bool {
	return cmp.Or(bytes.Compare(a.far[:], b.far[:]), a.addr.Compare(b.addr)) < 0
}

// send writes one request to a node and says whether it left. An address the host does
// not write to, because it is not out on the internet, is that node's end and nobody's
// failure: lists of nodes come from strangers. A packet that cannot leave this computer
// ends the call.
func (s *session) send(c *node, packet []byte) bool {
	err := s.conn.Send(s.ctx, c.written(), packet)
	switch {
	case err == nil:
		return true
	case s.ctx.Err() != nil:
	case sdk.ReasonOf(err) == sdk.ReasonUnreachable:
		s.broken = errNoPacket
	default:
		c.refused = true
		s.refused++
	}
	return false
}

// errNoPacket is the failure of a call whose packets do not leave. It names no node.
var errNoPacket = fmt.Errorf("%w: this computer could send no packet to a node of Kad; is it connected to the internet?", sdk.ErrUnreachable)

// nextDue is the moment the nearest answer is overdue.
func (s *session) nextDue() time.Time {
	var due time.Time
	for _, c := range s.flying {
		if due.IsZero() || c.due.Before(due) {
			due = c.due
		}
	}
	for _, d := range s.knocks {
		if due.IsZero() || d.due.Before(due) {
			due = d.due
		}
	}
	return due
}

// hear waits for the next packet until a moment, takes it, and gives up whoever is
// overdue by then.
func (s *session) hear(until time.Time) {
	if err := s.conn.SetDeadline(until); err != nil {
		s.broken = fmt.Errorf("%w: the socket for Kad's packets failed", sdk.ErrUnreachable)
		return
	}
	n, from, err := s.conn.Receive(s.buf)
	switch {
	case err == nil:
		s.take(from, s.buf[:n])
	case sdk.ReasonOf(err) != sdk.ReasonTimeout:
		if s.ctx.Err() == nil {
			s.broken = fmt.Errorf("%w: the socket for Kad's packets failed", sdk.ErrUnreachable)
		}
		return
	}
	now := s.n.host.Now()
	gone := 0
	for addr, c := range s.flying {
		if !c.due.After(now) {
			delete(s.flying, addr)
			if c.widening {
				c.widening = false // it answered before, and is no silent node for this
				sdk.Tracef(s.out, "< it did not answer that within %s", overdue)
				continue
			}
			c.silent = true
			gone++
		}
	}
	if gone > 0 && len(s.flying) == 0 && s.stalls < 3 {
		s.stalls++
		sdk.Tracef(s.out, "< %s asked did not answer within %s; strata goes on with the next nearest", plural(gone, "node", "nodes"), overdue)
	}
	for addr, d := range s.knocks {
		if !d.due.After(now) {
			delete(s.knocks, addr)
			s.unanswered(d)
		}
	}
	for addr, h := range s.gather {
		if !h.until.After(now) {
			delete(s.gather, addr)
		}
	}
}

// take reads one packet. It is an answer only where it comes from an address that was
// asked that very thing and echoes what was asked; everything else is dropped.
func (s *session) take(from string, packet []byte) {
	op, payload, ok := unframe(packet)
	switch {
	case !ok:
	case op == opBootstrapRes && s.knocks[from] != nil:
		s.bootstrapped(from, payload)
	case op == opLookupRes && s.flying[from] != nil:
		s.lookedAt(from, payload)
	case op == opSearchRes && s.gather[from] != nil:
		s.gathered(from, payload)
	}
}

// lookedAt takes the answer to a lookup: the nodes the asked node knows nearest the
// target. An answer about another target is none, and the node stays asked.
//
// Of the nodes listed, those are taken that aMule takes:
// one id for one address, the answering node's own address not at all, and at most two
// addresses of one /24, the answering node's counted in.
func (s *session) lookedAt(from string, payload []byte) {
	c := s.flying[from]
	most := findValue
	if c.widening {
		most = findMore
	}
	target, listed, ok := readLookup(payload, most)
	if target != s.target {
		return
	}
	delete(s.flying, from)
	widening := c.widening
	c.widening = false
	switch {
	case !ok && widening:
		s.odd++
		return
	case !ok:
		c.silent = true
		s.odd++
		return
	case !widening:
		c.answered = true
		s.answers++
	}
	if known := len(s.nodes); widening {
		defer func() {
			sdk.Tracef(s.out, "< it names %s the walk did not know", plural(len(s.nodes)-known, "node", "nodes"))
		}()
	}
	ips := map[netip.Addr]bool{c.addr.Addr(): true}
	nets := map[netip.Prefix]int{net24(c.addr.Addr()): 1}
	for _, k := range listed {
		ip := k.addr.Addr()
		if !k.usable() || ips[ip] || nets[net24(ip)] >= 2 {
			continue
		}
		ips[ip] = true
		nets[net24(ip)]++
		if s.nodes[ip] == nil {
			s.nodes[ip] = &node{contact: k, far: distance(k.id, s.target)}
		}
	}
}

func net24(ip netip.Addr) netip.Prefix {
	p, _ := ip.Prefix(24)
	return p
}

// lookedUp says for the trace how the lookup went, in counts.
func (s *session) lookedUp() string {
	near := 0
	for _, c := range s.nodes {
		if c.answered && c.far.near() {
			near++
		}
	}
	said := fmt.Sprintf("%d of %s asked answered in %s; %d of them %s near enough to be asked what is published there",
		s.answers, plural(s.lookups, "node", "nodes"), s.n.host.Now().Sub(s.began).Round(time.Second), near, isAre(near))
	if s.rested > 0 {
		said += fmt.Sprintf("; %s left alone, asked less than a minute ago", plural(s.rested, "node was", "nodes were"))
	}
	if s.refused > 0 {
		said += fmt.Sprintf("; %s not written to, at an address that is not out on the internet", plural(s.refused, "node was", "nodes were"))
	}
	if s.odd > 0 {
		said += fmt.Sprintf("; %s could not be read", plural(s.odd, "answer", "answers"))
	}
	return said
}

func isAre(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

// search sends the request of the question to the nodes that answered the lookup and are
// near enough to the target, the nearest first, and gathers what they send until each
// has been quiet for a while. A node that holds nothing under the target sends nothing
// at all: silence here is no "no".
func (s *session) search(q question) {
	var near []*node
	for _, c := range s.nodes {
		if c.answered && !c.lookedUp.IsZero() && c.far.near() {
			near = append(near, c)
		}
	}
	slices.SortFunc(near, func(a, b *node) int {
		if closer(a, b) {
			return -1
		}
		return 1
	})
	for _, c := range near {
		if s.searches >= maxSearches || !s.live() {
			break
		}
		if s.turn(q.kind, c.addr.Addr()) > 0 {
			s.restedAtSearch++
			continue
		}
		if !s.send(c, q.request) {
			continue
		}
		now := s.n.host.Now()
		c.searched = now
		s.gather[c.addr.String()] = &hearing{until: now.Add(overdue)}
		s.searches++
	}
	if s.restedAtSearch > 0 {
		sdk.Tracef(s.out, "%s near enough %s left alone: asked the same less than a minute ago.",
			plural(s.restedAtSearch, "node", "nodes"), wasWere(s.restedAtSearch))
	}
	if s.searches == 0 {
		return
	}
	sdk.Tracef(s.out, "> the %s near enough: %s", plural(s.searches, "node", "nodes"), q.ask)
	last := s.began.Add(gatherFor)
	for len(s.gather) > 0 && s.live() {
		until := last
		for _, h := range s.gather {
			if h.until.Before(until) {
				until = h.until
			}
		}
		if !s.n.host.Now().Before(last) {
			break
		}
		s.hear(until)
	}
}

func wasWere(n int) string {
	if n == 1 {
		return "was"
	}
	return "were"
}

// gathered takes one packet of a node's search answer. A packet about another target is
// no answer to what was asked.
func (s *session) gathered(from string, payload []byte) {
	target, entries, whole, ok := readSearch(payload)
	if !ok || target != s.target {
		return
	}
	h := s.gather[from]
	if h.packets == 0 {
		s.said++
	}
	h.packets++
	s.packets++
	if !whole {
		s.cut++
	}
	entries = entries[:min(len(entries), maxEntries-h.entries)]
	h.entries += len(entries)
	s.entries = append(s.entries, entries...)
	h.until = s.n.host.Now().Add(overdue)
	if h.entries >= maxEntries {
		delete(s.gather, from) // it has sent all a node sends; what else comes is dropped
	}
}

// enter gets in through the rows: every list is fetched, and the node of every row is
// sent a bootstrap request, which a node answers with twenty nodes it knows. A list that
// is a bootstrap edition names nodes to be asked that way too, a few of them and only
// until one has answered. The rows are asked side by side: the lists on goroutines of
// their own while the nodes are asked through the socket. knock is false for "Test it",
// which reads a list at every press and leaves the nodes in it alone.
//
// Once it is in, the call keeps what it learned, so that a call beside it finds the
// nodes; and where another call took the turn at every way in a moment ago, this one
// waits for what that one keeps (share).
func (s *session) enter(knock bool) {
	s.entered = true
	lists, admitted := s.n.fetchLists(s.ctx, s.out, s.lists, !knock, s.table.unread)
	if admitted > 0 && knock {
		s.entering()
	}
	var doors []*door
	for _, r := range s.rows {
		doors = append(doors, &door{to: r.to, addr: r.addr, row: r.row.ID})
	}
	sent := 0
	doors = s.ring(doors, &sent, knock)
	var editions []*edition
	for _, got := range lists() {
		switch {
		case got.err != nil:
			s.out.Failed(got.row.row.ID, got.err)
			if sdk.ReasonOf(got.err) == sdk.ReasonPaced {
				s.awaiting(got.since, listPatience)
			}
		case got.list.doors && knock:
			// The nodes of a bootstrap edition nearest the target: another question tries
			// other ones, so that the same few are not asked by every strata.
			l := &edition{row: got.row}
			editions = append(editions, l)
			nodes := slices.Clone(got.list.nodes)
			slices.SortFunc(nodes, func(a, b contact) int {
				da, db := distance(a.id, s.target), distance(b.id, s.target)
				return bytes.Compare(da[:], db[:])
			})
			for _, c := range nodes[:min(len(nodes), maxDoors)] {
				doors = append(doors, &door{to: c.addr.String(), addr: c.addr, row: got.row.row.ID, list: l})
			}
		case got.list.doors:
		default:
			s.read = append(s.read, got.row)
			for _, c := range got.list.nodes {
				s.learn(c)
			}
		}
	}
	doors = s.ring(doors, &sent, knock)
	if !s.live() {
		s.isIn()
		return
	}
	for _, d := range doors {
		if d.list == nil {
			s.out.Failed(d.row, fmt.Errorf("the node at %s was not asked this time: one question asks %d nodes for a start at most", d.to, maxDoors))
		}
	}
	for _, l := range editions {
		if l.tried > 0 && !l.answered {
			sdk.Tracef(s.out, "< none of the %s tried of the list at %s answered within %s", plural(l.tried, "node", "nodes"), l.row.host, overdue)
			s.out.Failed(l.row.row.ID, fmt.Errorf("%w: none of the %s tried of the list at %s answered a bootstrap request: the list may be old; "+
				"try another list, or add a node you know", sdk.ErrUnreachable, plural(l.tried, "node", "nodes"), l.row.host))
		}
	}
	if knock {
		s.n.keep(s.out, s)
		s.isIn()
		s.share()
	}
}

// ring sends the doors bootstrap requests, alpha in flight, and hears their answers. It
// returns the doors that were not asked because the question had asked as many as it
// asks.
func (s *session) ring(doors []*door, sent *int, knock bool) []*door {
	for s.live() {
		for len(s.knocks) < alpha && len(doors) > 0 && *sent < maxDoors && s.live() {
			d := doors[0]
			doors = doors[1:]
			if d.list != nil && d.list.answered {
				continue
			}
			if s.knock(d, knock) {
				*sent++
			}
		}
		if len(s.knocks) == 0 {
			break
		}
		s.hear(s.nextDue())
	}
	return doors
}

// learn takes a node that a list or a node of a row named.
func (s *session) learn(c contact) {
	if !c.usable() {
		return
	}
	if known := s.nodes[c.addr.Addr()]; known != nil {
		known.named = true
		return
	}
	s.nodes[c.addr.Addr()] = &node{contact: c, far: distance(c.id, s.target), named: true}
}

// knock sends one bootstrap request, and says whether it left. It is the one place such
// a request is sent, by a question and by "Test it": a node allows one address two of
// them a minute, so a node is sent one a minute at most, and the turn for that minute is
// taken before the request (pace.go). A node that is left alone has not failed: the row
// is said to be paced. In a question, a turn that another call took a moment ago is
// waited for (share).
func (s *session) knock(d *door, question bool) bool {
	who := askStart + " " + d.to
	if d.addr.IsValid() {
		who = askStart + " " + d.addr.Addr().String()
	}
	if wait := s.claim(who, rest); wait > 0 {
		if d.list == nil {
			sdk.Tracef(s.out, "%s is not asked: it was asked for nodes less than a minute ago, and is left alone for another %s.", d.to, wait)
			s.out.Failed(d.row, sdk.Paced("the node at %s was asked for nodes less than a minute ago; a node allows one internet address two such "+
				"requests a minute, so it is left alone for another %s", d.to, wait))
			if question {
				s.awaiting(rest-wait, overdue)
			}
		}
		return false
	}
	if question {
		s.entering()
	}
	if err := s.conn.Send(s.ctx, d.to, bootstrapRequest()); err != nil {
		switch {
		case s.ctx.Err() != nil:
		case sdk.ReasonOf(err) == sdk.ReasonUnreachable && d.addr.IsValid():
			s.broken = errNoPacket
		case sdk.ReasonOf(err) == sdk.ReasonUnreachable:
			// A name that is not found is that row's failure: a packet to a number that
			// cannot leave is the computer's.
			s.out.Failed(d.row, fmt.Errorf("%w: the node at %s could not be written to: its name was not found, or no packet can leave this computer; "+
				"check the node's address", sdk.ErrUnreachable, d.to))
		case d.list == nil:
			s.out.Failed(d.row, fmt.Errorf("%w: strata does not write to the node at %s", sdk.ErrNotReady, d.to))
		default:
			s.refused++
		}
		return false
	}
	// An answer echoes nothing, so it is known by the address it comes from: the socket
	// says where the packets to a name went (PacketConn.Destination). Two rows may lead
	// to one node, by two names: strata learns that only now, when both were written to.
	at := s.conn.Destination(d.to)
	if at == "" {
		s.out.Failed(d.row, fmt.Errorf("%w: strata cannot tell where the name of the node at %s led: check the node's address", sdk.ErrNotReady, d.to))
		return true
	}
	if d.list == nil {
		sdk.Tracef(s.out, "> %s: which nodes do you know? (a bootstrap request)", d.to)
	} else {
		if d.list.tried == 0 {
			sdk.Tracef(s.out, "> nodes of the list at %s, until one answers: which nodes do you know? (a bootstrap request)", d.list.row.host)
		}
		d.list.tried++
		d.nth = d.list.tried
	}
	if !d.addr.IsValid() {
		// The turn was taken at the name; it is noted at the address too, so that whoever
		// comes to this node by its number within the minute leaves it alone.
		if to, err := netip.ParseAddrPort(at); err == nil {
			s.claim(askStart+" "+to.Addr().String(), rest)
		}
	}
	if first := s.knocks[at]; first != nil {
		first.same = append(first.same, d)
		return true
	}
	d.due = s.n.host.Now().Add(overdue)
	s.knocks[at] = d
	return true
}

// bootstrapped takes the answer to a bootstrap request: the node's own id and the nodes
// it names. The answer echoes nothing, so the address it comes from is all it is known
// by: the one the request went to, which for a row typed by name the socket told. Where
// several requests went to that address, the answer is each one's.
func (s *session) bootstrapped(from string, payload []byte) {
	asked := append([]*door{s.knocks[from]}, s.knocks[from].same...)
	delete(s.knocks, from)
	at, err := netip.ParseAddrPort(from)
	sender, version, listed, ok := readBootstrap(payload)
	if !ok || err != nil {
		s.odd++
		for _, d := range asked {
			if d.list == nil {
				sdk.Tracef(s.out, "< %s: an answer strata cannot read", d.to)
				s.out.Failed(d.row, fmt.Errorf("%w: the node at %s sent an answer to a bootstrap request that strata cannot read: "+
					"is it a node of Kad that answers at that address and port?", sdk.ErrNotReady, d.to))
			}
		}
		return
	}
	// A node answers with twenty nodes at most; of an answer that lists more, the first
	// twenty are taken.
	fit := 0
	for _, c := range listed[:min(len(listed), maxBootstrap)] {
		if c.usable() {
			fit++
			s.learn(c)
		}
	}
	rows := 0
	for _, d := range asked {
		if d.list != nil {
			// A node of a bootstrap edition is asked this once and for nothing else: such
			// a list is read by many, and its nodes would otherwise be flooded.
			if !d.list.answered {
				sdk.Tracef(s.out, "< a node of the list at %s answered, the %s tried: it names %s", d.list.row.host, ordinal(d.nth), plural(fit, "node", "nodes"))
			}
			d.list.answered = true
			continue
		}
		if rows++; rows > 1 {
			sdk.Tracef(s.out, "< %s: the same node, by another name", d.to)
		} else {
			// The node of a row is one to walk from too: its answer told its id. Its
			// address is the user's word, wherever it is, so it is written to as the user
			// wrote it.
			self := s.nodes[at.Addr()]
			if self == nil {
				self = &node{}
				s.nodes[at.Addr()] = self
			}
			self.contact = contact{id: sender, addr: at, version: version}
			self.far, self.named, self.answered = distance(sender, s.target), true, true
			if !d.addr.IsValid() {
				self.to = d.to
			}
			sdk.Tracef(s.out, "< %s: a node of Kad version %d, which names %s", d.to, version, plural(fit, "node", "nodes"))
		}
		if fit == 0 {
			s.out.Failed(d.row, fmt.Errorf("%w: the node at %s answered and names no node strata can ask: it knows no other node yet", sdk.ErrNotReady, d.to))
		}
	}
}

// unanswered is the end of a bootstrap request nobody answered in time. For the node of
// a row that is the row's failure; of a list's nodes the next is tried.
func (s *session) unanswered(d *door) {
	for _, twin := range d.same {
		s.unanswered(twin)
	}
	if d.list != nil {
		return
	}
	sdk.Tracef(s.out, "< %s: no answer within %s", d.to, overdue)
	s.out.Failed(d.row, fmt.Errorf("%w: the node at %s did not answer a bootstrap request within %s: no node of Kad answers at that address and port now",
		sdk.ErrUnreachable, d.to, overdue))
}

// settle reports, once the walk is over, the lists that could be read and led nowhere:
// none of the nodes asked answered.
func (s *session) settle() {
	if !s.live() || s.answers > 0 || s.lookups == 0 {
		return
	}
	for _, r := range s.read {
		s.out.Failed(r.row.ID, fmt.Errorf("%w: none of the %s asked answered, the nodes of the list at %s among them: the list may be old; "+
			"try another list, or add a node you know", sdk.ErrUnreachable, plural(s.lookups, "node", "nodes"), r.host))
	}
}

func ordinal(n int) string {
	switch n {
	case 1:
		return "first"
	case 2:
		return "second"
	case 3:
		return "third"
	}
	return fmt.Sprintf("%dth", n)
}
