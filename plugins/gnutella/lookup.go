package gnutella

// A question by bytes: the walk through the DHT to where the programs that share a file
// publish that they do.
//
// A program that shares a file stores a value of the kind ALOC under the file's SHA-1 at
// the 20 nodes nearest to it, and stores it anew every hour: a value that is not stored
// again is gone after an hour. So a value is one program that said within the last hour
// that it shares the file, and is found by the name itself: the proof is "addressed".
//
// The walk asks the nodes it knows nearest to the key for the value, three at a time. A
// node that holds it sends it; one that does not names the 20 nodes it knows nearest,
// which are asked in turn, each once. It ends when a node sent values, or when the 20
// nearest nodes that are still there were all asked. Nothing is answered and nothing
// stored: strata says in every message that it cannot be reached, and such a node is in
// nobody's table.

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// alpha is how many questions are open at once: Kademlia's alpha, 3.
	alpha = 3
	// nearest is how many of the nearest nodes are asked before a walk gives up:
	// Kademlia's k, 20, the number of nodes a value is stored at.
	nearest = 20
	// maxAsked is how many nodes one walk asks in all: three times k.
	maxAsked = 3 * nearest
	// maxKnown bounds the nodes a walk remembers: what maxAsked answers can name.
	maxKnown = maxAsked * maxListed
	// answerWait is how long a node has to answer: three seconds, the shortest wait
	// gtk-gnutella gives a node itself.
	answerWait = 3 * time.Second
	// maxFetched is how many values one walk asks for one by one, by their creators, where
	// a node named more than it sent: what one node holds under one key, 16.
	maxFetched = maxValues
	// walkBy is how far into a call a walk still asks somebody new.
	walkBy = 30 * time.Second
	// maxKeys is how many SHA-1s one call looks up: the file's, and those of copies known
	// under another.
	maxKeys = 4
)

// stop is one node of a walk.
type stop struct {
	contact
	named    bool // its id is known: a contact a pong named has none until it answers
	asked    bool
	answered bool
	gone     bool // it stayed silent, could not be written to, or answered nonsense
	silent   bool // it was asked in this walk and said nothing in its time
}

// fetch is a question for one creator's value at a node that named it.
type fetch struct {
	at      *stop
	creator kuid
}

// walk is one lookup.
type walk struct {
	c     *call
	sock  *socket
	key   kuid
	self  kuid
	stops map[netip.AddrPort]*stop
	began time.Time
	// quiet are the addresses that stayed silent a while ago (kept.go): named again, they
	// are not asked, and spared counts them.
	quiet  map[netip.AddrPort]time.Time
	spared int
	// holders are the programs the DHT told of, by the id each published under.
	holders map[kuid]location
	// untold counts creators a node named whose value it then did not send.
	untold   int
	fetched  int
	asked    int
	answers  int
	silent   int
	nonsense int
	sources  int // nodes that sent values
}

// lookup walks to key from the nodes kept and the contacts a pong named. It returns the
// walk for what it found, and the nodes that answered for keeping.
func (c *call) lookup(sock *socket, key kuid, from []node, contacts []netip.AddrPort, quiet map[netip.AddrPort]time.Time) *walk {
	w := &walk{c: c, sock: sock, key: key, stops: map[netip.AddrPort]*stop{}, holders: map[kuid]location{}, quiet: quiet, began: c.n.host.Now()}
	// The id strata goes by is drawn for this walk and kept nowhere: nothing it does needs
	// to be known again.
	c.n.host.Random(w.self[:])
	for _, n := range from {
		w.stops[n.addr] = &stop{contact: contact{id: n.id, addr: n.addr}, named: true}
	}
	for _, addr := range contacts {
		if w.stops[addr] == nil {
			w.stops[addr] = &stop{contact: contact{addr: addr}}
		}
	}
	for addr, s := range w.stops {
		w.spare(addr, s)
	}
	sdk.Tracef(c.out, "> DHT: looking for who shares the file, starting from %s", count(len(w.stops), "node", "nodes"))
	w.run()
	return w
}

// run asks until the walk is over.
func (w *walk) run() {
	c := w.c
	for {
		if w.sources == 0 && c.n.host.Now().Sub(c.began) < walkBy {
			for _, s := range w.next(alpha - len(w.sock.open)) {
				w.ask(s, nil)
			}
		}
		q, packet, _, overdue, err := w.sock.next(c.ctx)
		if err != nil {
			sdk.Tracef(c.out, "< DHT: the walk broke off (%s)", sdk.ReasonOf(err))
			return
		}
		for _, late := range overdue {
			w.silent++
			switch about := late.about.(type) {
			case *stop:
				about.gone, about.silent = true, true
			case fetch:
				w.untold++
			}
		}
		if q == nil {
			if len(overdue) == 0 {
				return // nothing open, and nobody left to ask
			}
			continue
		}
		switch about := q.about.(type) {
		case *stop:
			w.heard(about, packet)
		case fetch:
			w.told(about, packet)
		}
	}
}

// next returns up to room nodes to ask now: the nearest that were not asked yet, among the
// 20 nearest that are not gone. A contact without an id, which a pong named, stands behind
// every node whose id is known: three of them are enough to learn who is near, and the
// others are asked only where fewer than 20 nodes are known by their id.
func (w *walk) next(room int) []*stop {
	if room <= 0 || w.asked >= maxAsked {
		return nil
	}
	live := make([]*stop, 0, len(w.stops))
	for _, s := range w.stops {
		if !s.gone {
			live = append(live, s)
		}
	}
	slices.SortFunc(live, func(a, b *stop) int {
		switch {
		case a.named != b.named:
			if a.named {
				return -1
			}
			return 1
		case a.named:
			if d := bytes.Compare(distance(a.id, w.key), distance(b.id, w.key)); d != 0 {
				return d
			}
		}
		return a.addr.Compare(b.addr)
	})
	var list []*stop
	for i, s := range live {
		if i == nearest || len(list) == room || w.asked+len(list) == maxAsked {
			break
		}
		if !s.asked {
			list = append(list, s)
		}
	}
	return list
}

// distance is how far an id lies from a key: the two XORed, read as a number.
func distance(id, key kuid) []byte {
	d := make([]byte, len(id))
	for i := range id {
		d[i] = id[i] ^ key[i]
	}
	return d
}

// ask puts the question to a node: for every value under the key, or for one creator's.
func (w *walk) ask(s *stop, creator *kuid) {
	id := newID(w.c.n.host)
	q := &question{id: id, to: s.addr.String(), about: s}
	if creator != nil {
		q.about = fetch{at: s, creator: *creator}
	} else {
		s.asked = true
		w.asked++
	}
	if w.sock.ask(w.c.ctx, q, findValue(id, w.self, w.key, creator), answerWait) {
		return
	}
	if creator != nil {
		w.untold++
		return
	}
	s.gone = true
	w.asked--
}

// heard reads a node's answer to the question for every value.
func (w *walk) heard(s *stop, packet []byte) {
	a, ok := readAnswer(packet)
	if !ok {
		s.gone = true
		w.nonsense++
		return
	}
	s.answered, s.named, s.id = true, true, a.sender
	w.answers++
	switch a.op {
	case opFoundNodes:
		contacts, _ := readNodes(a.body)
		for _, named := range contacts {
			if w.stops[named.addr] == nil && len(w.stops) < maxKnown {
				w.stops[named.addr] = &stop{contact: named, named: true}
				w.spare(named.addr, w.stops[named.addr])
			}
		}
	case opFoundValues:
		values, further, _ := readValues(a.body)
		if w.take(values) > 0 || len(further) > 0 {
			w.sources++
		}
		// What the node holds and did not send it names by creator: each is asked for at
		// the same node, one by one, as gtk-gnutella does.
		for _, creator := range further {
			if _, known := w.holders[creator]; known {
				continue
			}
			if w.fetched == maxFetched {
				w.untold++
				continue
			}
			w.fetched++
			w.ask(s, &creator)
		}
	default:
		w.nonsense++
	}
}

// told reads a node's answer to the question for one creator's value.
func (w *walk) told(f fetch, packet []byte) {
	a, ok := readAnswer(packet)
	if !ok || a.op != opFoundValues {
		w.untold++
		return
	}
	values, _, _ := readValues(a.body)
	if w.take(values) == 0 {
		w.untold++
	}
}

// take notes the values that are what was asked for: of the kind ALOC, under the key. It
// returns how many those were.
func (w *walk) take(values []value) int {
	taken := 0
	for _, v := range values {
		if v.key != w.key || v.kind != valueALOC {
			continue
		}
		l, ok := readLocation(v.data)
		if !ok {
			continue
		}
		taken++
		if len(w.holders) < maxPrograms {
			w.holders[v.creator] = l
		}
	}
	return taken
}

// spare takes a node out of the walk that stayed silent a while ago: the others go on
// naming a node that left, and each such node would be waited for again.
func (w *walk) spare(addr netip.AddrPort, s *stop) {
	if _, was := w.quiet[addr]; was && !s.gone {
		s.gone = true
		w.spared++
	}
}

// silentNodes returns the addresses to leave alone after the walk: those that were, less
// whoever answered now, and those that stayed silent in this walk, where count says that
// its silence is taken for absence.
func (w *walk) silentNodes(count bool) map[netip.AddrPort]time.Time {
	now := w.c.n.host.Now()
	silent := map[netip.AddrPort]time.Time{}
	for addr, at := range w.quiet {
		silent[addr] = at
	}
	for addr, s := range w.stops {
		switch {
		case s.answered:
			delete(silent, addr)
		case s.silent && count:
			silent[addr] = now
		}
	}
	return silent
}

// heardNodes returns the nodes to keep after the walk: those that answered, and of those
// it started from the ones it did not ask.
func (w *walk) heardNodes(from []node) []node {
	now := w.c.n.host.Now()
	var list []node
	for _, s := range w.stops {
		if s.answered {
			list = append(list, node{addr: s.addr, id: s.id, heard: now})
		}
	}
	for _, n := range from {
		if s := w.stops[n.addr]; s != nil && !s.asked {
			list = append(list, n)
		}
	}
	return list
}

// sighting is the copy the values under a key add up to, and false where no program shares
// the whole file. Size and Tiger tree root are stated where every such program states the
// same.
func (w *walk) sighting() (sdk.Sighting, bool) {
	whole, partial := 0, 0
	sizes, tths := map[int64]bool{}, map[string]bool{}
	for _, l := range w.holders {
		if l.partial {
			partial++
			continue
		}
		whole++
		sizes[l.size] = true
		tths[l.tth] = true
	}
	sha1 := fmt.Sprintf("%x", w.key[:])
	said := fmt.Sprintf("< DHT: asked %s, %d answered", count(w.asked, "node", "nodes"), w.answers)
	if w.sources > 0 {
		said += fmt.Sprintf("; %d of them told of %s that %s the file", w.sources, count(whole, "program", "programs"), plural(whole, "shares", "share"))
	} else {
		said += "; none holds a word about the file"
	}
	if partial > 0 {
		said += fmt.Sprintf("; %s that %s only a part of it %s no copy", count(partial, "program", "programs"), plural(partial, "has", "have"), plural(partial, "is", "are"))
	}
	if w.spared > 0 {
		said += fmt.Sprintf("; %s that stayed silent less than %s ago %s not asked again", count(w.spared, "node", "nodes"), silentFor, plural(w.spared, "was", "were"))
	}
	if w.untold > 0 {
		said += fmt.Sprintf("; of %d more a node gave the name and not the word", w.untold)
	}
	if w.sock.refused > 0 {
		said += fmt.Sprintf("; %s named %s not out on the internet", count(w.sock.refused, "address", "addresses"), plural(w.sock.refused, "is", "are"))
	}
	if took := w.c.n.host.Now().Sub(w.began); took >= time.Second {
		said += fmt.Sprintf("; the walk took %s", took.Round(time.Second))
	} else {
		said += "; the walk took less than a second"
	}
	sdk.Tracef(w.c.out, "%s", said)
	if whole == 0 {
		return sdk.Sighting{}, false
	}
	s := sdk.Sighting{
		Source:  sourceDHT,
		Locator: magnet(sha1),
		// A value ends an hour after it was stored: whoever is
		// counted here said so within the hour before the walk. The sentence is kept with
		// the copy and read on a later day too, so it names the hour by the question.
		Holder: fmt.Sprintf("%s said in Gnutella's DHT, within the hour before strata asked, that %s this file",
			count(whole, "program", "programs"), plural(whole, "it shares", "they share")),
		Copies: whole,
		Names:  []sdk.Name{{Scheme: "sha1", Value: sha1}},
		Proof:  sdk.Addressed,
	}
	if len(sizes) == 1 {
		for size := range sizes {
			s.Size = size
		}
	}
	if len(tths) == 1 {
		for tth := range tths {
			if tth != "" {
				s.Names = append(s.Names, sdk.Name{Scheme: "tth", Value: tth})
			}
		}
	}
	return s, true
}
