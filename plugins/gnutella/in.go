package gnutella

// Getting in: who is there to ask. Hosts are pinged by packet, a few at a time, and say
// in their pong what they are and whom else they know. Nobody is connected to here.
//
// What is asked first is what the user named and what strata kept: the rows for hosts
// and the ultrapeers that answered before. Only where those give nothing is a host cache
// asked, and then the hosts a pong named. Each address is pinged once in a call and
// once a minute at most (pace.go), and a call pings 30 addresses the network named at
// most.

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// pingWait is how long a pong is waited for: a short bound, since a question has no
	// time for the long waits and retries a program that stays online can afford.
	pingWait = 2 * time.Second
	// pingRound is how many addresses are pinged at once, and maxNamed how many addresses
	// the network named a call pings in all: 30, which is the most one pong names. Many
	// of the hosts a cache names no longer answer, and fewer are ultrapeers.
	pingRound = 10
	maxNamed  = 30
	// enoughContacts is how many contacts of the DHT a lookup wants to start from: as
	// many as it asks at once.
	enoughContacts = alpha
)

// door is an ultrapeer a search may connect to.
type door struct {
	addr string // "host:port", as it is dialled
	// row is set for a host the user named: it is shown by its address, and its failure
	// is that row's.
	row *way
	// at is the address the ultrapeer is kept under; invalid for a row, which is a row.
	at netip.AddrPort
}

// target is one address that is pinged.
type target struct {
	addr string
	row  *way
	at   netip.AddrPort // the address, where it is known as a number
	// also is the other word the same host is pinged under: for a row that is written by
	// name the address its name leads to, and for an ultrapeer that is kept under such an
	// address the row's name. Empty where there is none. Before a row's packet has left,
	// the address is the one its name led to the last time, if it ever answered; once it
	// has left, it is where the packet went (lead).
	also string
	// paced is set for a row by name whose packet went to a host that strata had pinged at
	// its address within the minute: for how much longer that host answers no ping. Such a
	// row's silence is strata's own pace, and no failure.
	paced time.Duration
}

// rowTarget makes the target of a row. led says where the names of rows led the last
// time: the ultrapeers that are kept, by the row each answered as.
func (c *call) rowTarget(i int, led map[string]netip.AddrPort) *target {
	t := &target{addr: c.rows[i].addr, row: &c.rows[i]}
	if at, err := netip.ParseAddrPort(t.addr); err == nil {
		t.at = at
	} else if at, known := led[t.addr]; known {
		t.at, t.also = at, at.String()
	}
	return t
}

// ledBy returns where the names of rows led the last time. Of two ultrapeers kept under
// one name the first counts: the one heard last.
func ledBy(kept []ultrapeer) map[string]netip.AddrPort {
	led := map[string]netip.AddrPort{}
	for _, u := range kept {
		if _, known := led[u.row]; u.row != "" && !known {
			led[u.row] = u.addr
		}
	}
	return led
}

// entry is what a call knows once it asked around.
type entry struct {
	doors    []door
	contacts []netip.AddrPort
	// known are the ultrapeers to keep after the call, by address.
	known map[netip.AddrPort]*ultrapeer
	// resting is the shortest time after which somebody who was left alone may be asked
	// again, and 0 where nobody was.
	resting time.Duration
	// failed are the rows that could not be asked, each with why, and turned the first
	// thing an ultrapeer that is no row said when it turned strata away.
	failed map[string]error
	turned error
	// aside counts the hosts that were not asked because they said at their door, a while
	// ago, that they are a leaf themselves or of a closed network (leaf.go).
	aside int
	// learned says that the call heard something worth keeping: somebody was pinged or
	// connected to. A call that found everybody resting keeps nothing, and so cannot undo
	// what a call beside it kept a moment before.
	learned bool
}

func newEntry() *entry {
	return &entry{known: map[netip.AddrPort]*ultrapeer{}, failed: map[string]error{}}
}

// asking is one round of getting in after another.
type asking struct {
	c      *call
	sock   *socket
	want   wanted
	e      *entry
	queued map[string]bool // addresses that are or were in line
	doors  map[string]bool // addresses that are a door already
	silent map[string]bool // addresses that were pinged in this call and did not answer
	asided map[string]bool // addresses that are set aside, and were said to be
	// led is where the rows by name led in this call, by address: the same host is not
	// pinged at its address as well.
	led   map[string]*target
	named int // addresses the network named that were pinged
}

func (c *call) asking(sock *socket, want wanted) *asking {
	return &asking{c: c, sock: sock, want: want, e: newEntry(), queued: map[string]bool{}, doors: map[string]bool{},
		silent: map[string]bool{}, asided: map[string]bool{}, led: map[string]*target{}}
}

// getIn asks around for what a call wants: doors for a search, contacts for a lookup. sock
// may be nil where the host hands out no socket: then nobody is pinged, and the rows for
// hosts and the ultrapeers kept are taken as they are.
func (c *call) getIn(sock *socket, want wanted) *entry {
	a := c.asking(sock, want)
	var queue, caches []*target
	line := func(list *[]*target, t *target) {
		if !a.queued[t.addr] {
			a.queued[t.addr] = true
			*list = append(*list, t)
		}
	}
	kept := c.ultrapeers()
	led := ledBy(kept)
	for i := range c.rows {
		t := c.rowTarget(i, led)
		if t.row.cache() {
			line(&caches, t)
			continue
		}
		line(&queue, t)
		if t.also != "" {
			a.queued[t.also] = true // the same host, kept under its address: asked as the row
		}
	}
	for _, u := range kept {
		a.e.known[u.addr] = &u
		line(&queue, &target{addr: u.addr.String(), at: u.addr, also: u.row})
	}
	cachesAsked := false
	for !a.enough() {
		if len(queue) == 0 {
			if cachesAsked || !a.nothing() {
				break
			}
			// What the user named and what was kept gave nothing: the caches.
			cachesAsked, queue = true, caches
			continue
		}
		var batch []*target
		for len(queue) > 0 && len(batch) < pingRound {
			t := queue[0]
			queue = queue[1:]
			if a.pingable(t) {
				batch = append(batch, t)
			}
		}
		for _, more := range a.ping(batch) {
			if a.e.known[more] == nil {
				line(&queue, &target{addr: more.String(), at: more})
			}
		}
	}
	return a.e
}

// enough says whether a call has what it wants.
func (a *asking) enough() bool {
	return (!a.want.hosts || len(a.e.doors) >= sideBySide) && (!a.want.contacts || len(a.e.contacts) >= enoughContacts)
}

// nothing says whether a call lacks something it wants altogether: only then is a cache
// asked.
func (a *asking) nothing() bool {
	return (a.want.hosts && len(a.e.doors) == 0) || (a.want.contacts && len(a.e.contacts) == 0)
}

// open makes a door of an address, once. A host that is no row and said at its door that
// it is nobody a leaf can ask is none, whatever a pong says of it: also the host a cache
// is itself, which is pinged as the cache.
func (a *asking) open(addr string, row *way, at netip.AddrPort) {
	if a.doors[addr] || !a.want.hosts {
		return
	}
	a.doors[addr] = true
	if row == nil && a.setAside(addr) {
		return
	}
	a.e.doors = append(a.e.doors, door{addr: addr, row: row, at: at})
}

// pingable says whether a target is pinged now. One that was pinged too lately is not: an
// ultrapeer that is kept answered that ping, or it would not be kept, and is a door all
// the same; a row is said, with how much longer it is left alone, and is a door if it is
// kept as an ultrapeer.
func (a *asking) pingable(t *target) bool {
	kept := a.e.known[t.at]
	if t.row == nil && a.setAside(t.addr) {
		// It said at its door that it is a leaf itself, or of a closed network, whatever
		// its pong says (leaf.go).
		delete(a.e.known, t.at)
		return false
	}
	if t.row == nil && kept == nil {
		if a.named == maxNamed || !a.want.hosts {
			return false // enough strangers pinged; and none is pinged for contacts alone
		}
		a.named++
	}
	if a.sock == nil {
		// No socket: a host the user named and an ultrapeer kept are doors unasked.
		if t.row == nil && kept != nil && kept.room > 0 {
			a.open(t.addr, nil, t.at)
		} else if t.row != nil && !t.row.cache() {
			a.open(t.addr, t.row, netip.AddrPort{})
		}
		return false
	}
	wait := a.c.claimPing(t, a.silent[t.also])
	switch {
	case wait == 0:
		return true
	case t.row != nil:
		sdk.Tracef(a.c.out, "%s is not pinged: it answers one ping a minute, and strata asks a cache every three minutes at most. It is left alone for another %s.", t.addr, wait)
		if a.e.resting == 0 || wait < a.e.resting {
			a.e.resting = wait
		}
		if !t.row.cache() && kept != nil {
			a.open(t.addr, t.row, netip.AddrPort{}) // it said it is an ultrapeer when it was pinged
		}
	case kept != nil && kept.room > 0:
		a.open(t.addr, nil, t.at)
	}
	return false
}

// setAside says whether a host is set aside for what it said at its door, counts it, and
// says so in the conversation: once for each host, without its address.
func (a *asking) setAside(addr string) bool {
	wait := a.c.resting(aside(addr))
	if wait == 0 {
		return false
	}
	if !a.asided[addr] {
		a.asided[addr] = true
		a.e.aside++
		sdk.Tracef(a.c.out, "A host is not asked: it said at its door that it is a leaf itself, or of a closed network, and is left alone for another %s.", wait.Round(time.Second))
	}
	return true
}

// ping pings a batch side by side, waits for the pongs, and returns the hosts they named.
func (a *asking) ping(batch []*target) []netip.AddrPort {
	if len(batch) == 0 {
		return nil // nobody may be pinged now, or there is no socket to ping by
	}
	c, e := a.c, a.e
	strangers, strangersHeard, strangersOpen := 0, 0, 0
	refused := a.sock.refused
	e.learned = e.learned || len(batch) > 0
	for _, t := range batch {
		if row := a.led[t.addr]; row != nil && t.row == nil {
			// The host of a row by name whose packet has just left: that was its ping of
			// this minute, and the turn taken for this one was the row's.
			row.paced = 0
			continue
		}
		id := newID(c.n.host)
		if !a.sock.ask(c.ctx, &question{id: id, to: t.addr, about: t}, ping(id, a.want), pingWait) {
			if t.row != nil {
				e.failed[t.row.row.ID] = fmt.Errorf("%w: no packet could be sent to %s", sdk.ErrUnreachable, t.addr)
			}
			delete(e.known, t.at)
			continue
		}
		a.lead(t)
		if t.row != nil {
			sdk.Tracef(c.out, "> %s: ping, asking %s", t.addr, a.want)
		} else {
			strangers++
		}
	}
	if strangers > 0 {
		sdk.Tracef(c.out, "> ping to %s strata knows of, asking %s", count(strangers, "host", "hosts"), a.want)
	}
	var more []netip.AddrPort
	var silent []*target
	defer func() {
		for _, t := range silent {
			a.open(t.addr, t.row, netip.AddrPort{})
		}
	}()
	for {
		q, packet, _, overdue, err := a.sock.next(c.ctx)
		if err != nil {
			// The socket itself failed: whoever still waits could not be asked.
			for _, open := range a.sock.open {
				if t := open.about.(*target); t.row != nil {
					e.failed[t.row.row.ID] = fmt.Errorf("%w: %s could not be pinged (%s)", sdk.ErrUnreachable, t.addr, sdk.ReasonOf(err))
				}
			}
			clear(a.sock.open)
			break
		}
		for _, late := range overdue {
			t := late.about.(*target)
			if t.paced > 0 {
				// Its host answered strata at its address within the minute, and answers one
				// ping a minute: nothing failed, and whoever is kept stays kept.
				sdk.Tracef(c.out, "< %s: no answer within %s: strata pinged its host at its address a moment ago, and a host answers one ping a minute. It is left alone for another %s.", t.addr, pingWait, t.paced)
				e.failed[t.row.row.ID] = sdk.Paced("%s was pinged at its address a moment ago and is left alone for another %s: a host answers one ping a minute", t.addr, t.paced)
				if e.resting == 0 || t.paced < e.resting {
					e.resting = t.paced
				}
				if !t.row.cache() && e.known[t.at] != nil {
					a.open(t.addr, t.row, netip.AddrPort{}) // it said it is an ultrapeer when it was pinged
				}
				continue
			}
			a.silent[t.addr] = true
			delete(e.known, t.at)
			if t.row != nil {
				sdk.Tracef(c.out, "< %s: no answer within %s", t.addr, pingWait)
				// A host answers an address one ping a minute, whichever program sent the one
				// before: the commonest reason for silence where the host is there.
				e.failed[t.row.row.ID] = fmt.Errorf("%w: %s did not answer a ping within %s (a host answers an address one ping a minute, whichever program sent it)", sdk.ErrUnreachable, t.addr, pingWait)
				if !t.row.cache() {
					// A host the user named is tried by connection all the same, behind those
					// that answered: its packets may be lost where its connections are not.
					silent = append(silent, t)
				}
			}
		}
		if q == nil {
			if len(overdue) == 0 {
				break
			}
			continue
		}
		t := q.about.(*target)
		p, ok := readPong(packet, a.want)
		if !ok {
			delete(e.known, t.at)
			if t.row != nil {
				sdk.Tracef(c.out, "< %s: an answer that is no pong", t.addr)
				e.failed[t.row.row.ID] = fmt.Errorf("%w: %s answered a ping with something that is no pong; is it a Gnutella host?", sdk.ErrNotReady, t.addr)
			}
			continue
		}
		if t.row == nil && t.also != "" {
			c.rest(pinged(t.also), pingRest) // the same host under the name of its row
		}
		more = append(more, p.hosts...)
		e.contacts = append(e.contacts, p.contacts...)
		room := p.ultrapeer && p.room > 0
		switch {
		case t.row != nil && !t.row.cache():
			// A host the user named: a door if it is an ultrapeer, whatever room it says.
			sdk.Tracef(c.out, "< %s: %s", t.addr, p.said(a.want))
			if p.ultrapeer {
				a.open(t.addr, t.row, netip.AddrPort{})
				if t.at.IsValid() {
					a.know(t.at, p, t.addr) // so that the next question knows it without a ping
				}
			} else {
				delete(e.known, t.at)
			}
		case t.row != nil:
			// A cache that is an ultrapeer itself is a host the network named: it is
			// connected to at the address its pong came from, like any other.
			sdk.Tracef(c.out, "< %s: %s", t.addr, p.said(a.want))
			if room && t.at.IsValid() {
				a.know(t.at, p, t.addr)
				a.open(t.at.String(), nil, t.at)
			}
		case p.ultrapeer:
			strangersHeard++
			a.know(t.at, p, "")
			if room {
				strangersOpen++
				a.open(t.addr, nil, t.at)
			}
		default:
			strangersHeard++
			delete(e.known, t.at) // it answered, and is no ultrapeer
		}
	}
	if strangers > 0 {
		said := fmt.Sprintf("< %d of %d answered within %s", strangersHeard, strangers, pingWait)
		if a.want.hosts {
			said += fmt.Sprintf(", %d as %s with room for a leaf", strangersOpen, plural(strangersOpen, "an ultrapeer", "ultrapeers"))
		}
		if n := a.sock.refused - refused; n > 0 {
			said += fmt.Sprintf("; %s named %s not out on the internet, and not written to", count(n, "address", "addresses"), plural(n, "is", "are"))
		}
		sdk.Tracef(c.out, "%s", said)
	}
	return more
}

// lead notes where a row that is written by name led, once its packet has left: the
// socket knows the address then, whether an answer comes or not (PacketConn.Destination).
// The row and that address are one host, which answers one ping a minute however it is
// written to: the turn at the address is taken now, unless it was taken before the packet
// because the address was known from the last time (claimPing). Where somebody else had
// it, strata pinged that host at its address within the minute: the packet is out all the
// same, since only sending tells where a name leads, and silence in answer is the pace's.
// Not so where the address stayed silent in this very call: then the host is not there.
func (a *asking) lead(t *target) {
	if t.row == nil {
		return
	}
	at, err := netip.ParseAddrPort(a.sock.led(t.addr))
	if err != nil || at.String() == t.addr {
		return // written as an address, or the socket does not say
	}
	a.led[at.String()] = t
	t.at = at
	if t.also == at.String() {
		return
	}
	t.also = at.String()
	if wait := a.c.claim(pinged(t.also), pingRest); wait > 0 && !a.silent[t.also] {
		t.paced = wait
	}
}

// pingRestOf is how long a target is left alone after a ping: a cache longer than a host.
func pingRestOf(t *target) time.Duration {
	if t.row != nil && t.row.cache() {
		return cacheRest
	}
	return pingRest
}

// know notes an ultrapeer that answered, for keeping. row is the address of the row it
// answered as, and empty for an ultrapeer the network named: where that row is written by
// name, the name is kept beside the address it led to, and beside no other.
func (a *asking) know(at netip.AddrPort, p pong, row string) {
	u := &ultrapeer{addr: at, heard: a.c.n.host.Now(), room: p.room, dht: p.dht}
	if kept := a.e.known[at]; kept != nil {
		u.worked, u.row = kept.worked, kept.row
	}
	if row != "" && row != at.String() {
		for _, other := range a.e.known {
			if other.row == row {
				other.row = ""
			}
		}
		u.row = row
	}
	a.e.known[at] = u
}

// String says what a ping asks for, for the conversation.
func (w wanted) String() string {
	switch {
	case w.hosts && w.contacts:
		return "for ultrapeers and for nodes of the DHT"
	case w.contacts:
		return "for nodes of the DHT"
	default:
		return "for ultrapeers"
	}
}

// said says what a pong told, for the conversation: counts, never an address.
func (p pong) said(want wanted) string {
	what := "a host that is no ultrapeer"
	if p.ultrapeer {
		what = fmt.Sprintf("an ultrapeer with room for %s", count(p.room, "leaf", "leaves"))
	}
	if want.hosts {
		what += fmt.Sprintf("; it names %s", count(len(p.hosts), "host", "hosts"))
	}
	if want.contacts {
		what += fmt.Sprintf("; it names %s of the DHT", count(len(p.contacts), "node", "nodes"))
	}
	return what
}

// failures reports the rows that could not be asked.
func (c *call) failures(e *entry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, w := range c.rows {
		if err := e.failed[w.row.ID]; err != nil {
			c.out.Failed(w.row.ID, err)
		}
	}
}

// weight orders what kept a call out: a failure says more than an ultrapeer's wish, and a
// wish more than strata's own pace.
func weight(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, sdk.ErrPaced):
		return 1
	case errors.Is(err, sdk.ErrBusy):
		return 2
	default:
		return 3
	}
}

// noWayIn is the error of a call that found nobody to ask: the weightiest thing that kept
// it out, in the words of whoever said it first.
//
// Where that is strata's own pace alone, the call ends as paced: nobody was asked again
// so soon, nothing failed, and nobody rests for it. Where an ultrapeer asked to be left
// alone, the error is still never of the class "busy": the core leaves a whole network
// alone for the time such an error names, and one ultrapeer's wish is not Gnutella's. The
// words say when to come back; the class would keep the DHT from being asked for as long,
// and every other ultrapeer.
func (c *call) noWayIn(e *entry, what string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	first := e.turned
	for _, w := range c.rows {
		if err := e.failed[w.row.ID]; weight(err) > weight(first) {
			first = err
		}
	}
	// No host cache ships, so "another" is one the user knows of: the advice names what
	// always helps first, a Gnutella program of the user's own or of a friend.
	const advice = "dd a host you know, as your own gtk-gnutella, or another host cache"
	switch {
	case weight(first) == 3:
		return fmt.Errorf("%w; nobody else could be asked %s. A%s", first, what, advice)
	case weight(first) == 2:
		return fmt.Errorf("%s; nobody else could be asked %s. Ask again later, or a%s", first.Error(), what, advice)
	case c.packetless:
		return fmt.Errorf("%w: strata can send no single packets here, so no host cache can be asked, and it knows no ultrapeer to connect to without one; add a Gnutella host you know", sdk.ErrUnsupported)
	case e.resting > 0:
		return sdk.Paced("strata asked Gnutella a moment ago, and knows nobody to ask %s whom it may ask again so soon: ask again in %s, or a%s", what, e.resting, advice)
	case e.aside > 0:
		return fmt.Errorf("%w: strata knows nobody on Gnutella to ask %s but %s that said at %s door that %s no ultrapeer, or of a closed network, and %s left alone for it; a%s", sdk.ErrNotReady, what,
			count(e.aside, "host", "hosts"), plural(e.aside, "its", "their"), plural(e.aside, "it is", "they are"), plural(e.aside, "is", "are"), advice)
	default:
		return fmt.Errorf("%w: strata found nobody on Gnutella to ask %s; a%s", sdk.ErrUnreachable, what, advice)
	}
}
