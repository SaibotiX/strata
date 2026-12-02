package kad

// The pace: whom strata leaves alone, and for how long. It is strata's own pace, the one
// the network's programs keep, and no wish of anybody: a node counts what one internet
// address sends it of each kind of request in a minute, drops what is beyond its limit
// without a word and bans the address at five times as many (aMule's limits are 10 lookups,
// 3 searches of a kind and 2 bootstrap requests a minute). The user's eMule or aMule shares
// that address, and so does every other question of strata's.
//
// Every request therefore takes a turn before it is sent (sdk.Turn), in the one place its
// kind is sent: one step of the host's store, which two calls at the same moment cannot
// both take, linked into strata and as a plugin file alike. A turn is a word of its own
// in the store that ends by itself, so nothing is cleared. The fetch of a list takes a
// turn too, for a day. Whoever is left alone is said with sdk.Paced: nothing failed.

import (
	"net/netip"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// rest is how long a node that was sent a request of one kind is sent no second one
	// of that kind. One a minute stays below every limit of a node, with room for the
	// user's own eMule: two bootstrap requests a minute are the smallest of them.
	rest = time.Minute
	// listEvery is how long a list is not fetched again by a question. aMule fetches a
	// list when it has none at its start, and never again by itself; public lists are written anew every few days. A strata that keeps no node
	// that answers, at a computer whose packets do not get out, would otherwise fetch it
	// at every question. "Test it" fetches at every press: that is the user's own.
	listEvery = 24 * time.Hour

	// The kinds of request a node counts apart, as the words their turns are kept under.
	askStart   = "bootstrap"
	askLookup  = "lookup"
	askSources = "sources"
	askWords   = "words"
	// askList is the word of a list's fetch, and askQuiet that of its web server's wish
	// to be left alone (rows.go).
	askList  = "fetched"
	askQuiet = "list"
)

// turn takes the turn at one node for one kind of request. It returns 0 where the
// request may be sent, and otherwise for how much longer the node is left alone. A store
// that takes or tells nothing costs one line of the conversation, and the request is
// sent as if nothing were kept: a memory is no condition of an answer.
func (s *session) turn(kind string, at netip.Addr) time.Duration {
	return s.claim(kind+" "+at.String(), rest)
}

// claim is turn for any word and time.
func (s *session) claim(who string, every time.Duration) time.Duration {
	wait, err := sdk.Turn(s.n.host, who, every)
	if err != nil {
		if !s.unkept && !s.table.unread { // a store that cannot be read was said already
			s.unkept = true
			sdk.Tracef(s.out, "strata cannot keep whom it asks (%v): it asks as if nobody had been asked before.", err)
		}
		return 0
	}
	return wait
}

// enteringKey is kept while a question gets in through its rows, and enteringFor is how
// long it lasts where the question does not live to remove it: the time a list's fetch
// and a row's answer may take together. A question beside it waits only while it lies
// there (share).
const (
	enteringKey = "entering"
	enteringFor = listPatience + 2*overdue
)

// entering notes, once, that this call took a turn at a way in and is getting in now.
func (s *session) entering() {
	if s.inside || s.table.unread {
		return
	}
	s.inside = true
	_ = s.n.host.Store(enteringKey, []byte("1"), s.n.host.Now().Add(enteringFor)) // a memory: not kept, nobody waits
}

// isIn removes the note: what the call learned is kept, or it learned nothing.
func (s *session) isIn() {
	if s.inside {
		s.inside = false
		_ = s.n.host.Store(enteringKey, nil, time.Time{})
	}
}

// share waits for a call beside this one that is getting in at this very moment: it took
// the turn at a list or at the node of a row seconds ago, and keeps the nodes it learns
// as soon as it has them. So of several questions that begin with nothing kept one
// fetches the list and one asks the node, and all of them walk. It looks once a second,
// while the other says that it is getting in and for as long as its answer may take; the
// first two seconds it waits in any case, since the other takes its turn before it says
// so.
func (s *session) share() {
	if len(s.nodes) > 0 || s.await <= 0 || s.table.unread {
		return
	}
	waited := time.Duration(0)
	for ; waited < s.await && s.live(); waited += time.Second {
		if busy, err := s.n.host.Load(enteringKey); waited >= 2*time.Second && (err != nil || len(busy) == 0) {
			break
		}
		if s.n.host.Wait(s.ctx, time.Second) != nil {
			return
		}
		t, err := s.n.read()
		if err != nil {
			return
		}
		for ip, k := range t.nodes {
			s.nodes[ip] = &node{contact: k.contact, far: distance(k.id, s.target)}
		}
		if len(s.nodes) > 0 {
			sdk.Tracef(s.out, "Another question got in at the same moment: strata waited %s for it and starts from the %s it kept.",
				waited+time.Second, plural(len(s.nodes), "node", "nodes"))
			return
		}
	}
	sdk.Tracef(s.out, "Another question took its turn at the way in a moment ago: strata waited %s for the nodes it would keep, and none came.", waited)
}

// awaiting notes that somebody else took a turn since ago, whose answer may take up to
// patience: the call waits that long for what the other keeps, if it gets no node itself.
func (s *session) awaiting(since, patience time.Duration) {
	if left := patience + time.Second - since; since < patience+time.Second && left > s.await {
		s.await = left
	}
}
