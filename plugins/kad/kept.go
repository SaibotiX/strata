package kad

// What the plugin keeps from one call to the next and from one run of strata to the next:
// through its host (Host.Store, Host.Load) and in no variable, so that it remembers the
// same linked into strata, built as a file, and after a restart. Under one key, the nodes
// to start a walk from: those that answered, and those a list named that were not asked
// yet; each with its id, without which a node answers no lookup.
//
// It is a memory and no record: without it the plugin answers the same, only slower, and
// gets in through its rows. A value is read back as a stranger's: what was cut short, is
// of another version or says what this plugin would not have written is nothing kept. A
// store that cannot be read or takes nothing costs a line in the trace, never an answer.
// No identity is kept: none of the four requests carries one.
//
// Whom the plugin asked within the last minute, when a list was last fetched, and a wish
// for quiet of a web server that offers a list are kept apart, each under a word of its
// own that ends by itself (pace.go).

import (
	"cmp"
	"encoding/json"
	"net/netip"
	"slices"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// keptKey is the one key of the table.
	keptKey = "nodes"
	// keptVersion is the form of the value.
	keptVersion = 1
	// maxKept bounds the nodes kept: as many as aMule writes into its own nodes.dat.
	// Beyond it the nodes heard longest ago make room.
	maxKept = 200
	// keptFor is how long a node is kept that was not heard again, and so how long the
	// whole lasts after its last question: the seven days after which strata checks a
	// file again, and three more. With seven alone, a strata that follows one file would
	// find nothing kept at its weekly question and fetch the list every week; so it asks
	// the nodes it heard a week before first. Nodes come and go by the hour: of a list
	// a few days old, many no longer answer.
	keptFor = 10 * 24 * time.Hour
)

// known is a node of the table.
type known struct {
	contact
	heard   time.Time // when it last answered; zero for a node no question was put to yet
	learned time.Time // when a list or a node named it
}

// table is what is kept: the nodes by their address, since a node allows an address and
// knows no port.
type table struct {
	nodes map[netip.Addr]known
	// unread says the store could not be read: nothing is then written either, because
	// what lies there is not known.
	unread bool
}

type keptNode struct {
	ID      string `json:"id"`
	At      string `json:"at"`
	Kad     int    `json:"kad"`
	Heard   int64  `json:"heard,omitempty"`
	Learned int64  `json:"learned,omitempty"`
}

type keptTable struct {
	V     int        `json:"v"`
	Nodes []keptNode `json:"nodes,omitempty"`
}

// recall reads the table. A store that cannot be read is said in one line, and the call
// goes on as if nothing were kept, through its rows.
func (n *network) recall(out sdk.Sink) table {
	t, err := n.read()
	if err != nil {
		sdk.Tracef(out, "What strata kept of Kad's nodes cannot be read (%v): it gets in through the rows, as if for the first time.", err)
		t.unread = true
	}
	return t
}

// read returns the table as it is kept now, and an error only where the store could not
// be read.
func (n *network) read() (table, error) {
	t := table{nodes: map[netip.Addr]known{}}
	value, err := n.host.Load(keptKey)
	if err != nil {
		return t, err
	}
	var k keptTable
	if len(value) == 0 || json.Unmarshal(value, &k) != nil || k.V != keptVersion {
		return t, nil
	}
	now := n.host.Now()
	// Only what keep writes: a time that has been, and not longer ago than a node is kept.
	moment := func(unix int64, most time.Duration) (time.Time, bool) {
		at := time.Unix(unix, 0)
		return at, unix > 0 && !at.After(now) && now.Sub(at) < most
	}
	for _, kn := range k.Nodes[:min(len(k.Nodes), maxKept)] {
		node := known{}
		var ok bool
		if node.id, ok = parseID(kn.ID); !ok || kn.Kad < 0 || kn.Kad > 0xFF {
			continue
		}
		node.version = byte(kn.Kad)
		if node.addr, err = netip.ParseAddrPort(kn.At); err != nil || node.addr.String() != kn.At || !node.usable() {
			continue
		}
		heard, wasHeard := moment(kn.Heard, keptFor)
		learned, wasLearned := moment(kn.Learned, keptFor)
		if wasHeard {
			node.heard = heard
		}
		if wasLearned {
			node.learned = learned
		}
		if _, twice := t.nodes[node.addr.Addr()]; twice || (!wasHeard && !wasLearned) {
			continue
		}
		t.nodes[node.addr.Addr()] = node
	}
	return t, nil
}

// keep writes what a call learned into the table: the nodes that answered, with this
// moment; the nodes a row named; no longer those that were asked and said nothing. It
// reads the table anew first, so that what another call kept meanwhile stays, and says
// how many nodes are kept now. Calls of one run take turns here; two runs, or two calls
// of a plugin file, can both read and write, and what the later one wrote stays: the
// other's nodes are then learned again. A cold call keeps twice: once it is in, so that a
// call beside it finds its nodes, and at its end.
func (n *network) keep(out sdk.Sink, s *session) (kept int, ok bool) {
	if s.table.unread || !s.touched() {
		return 0, false
	}
	n.keeping.Lock()
	defer n.keeping.Unlock()
	t, err := n.read()
	if err != nil {
		sdk.Tracef(out, "strata could not keep Kad's nodes for the next time (%v).", err)
		return 0, false
	}
	now := n.host.Now()
	for ip, node := range s.nodes {
		was, had := t.nodes[ip]
		switch {
		case node.answered:
			t.nodes[ip] = known{contact: node.contact, heard: now, learned: was.learned}
		case node.silent || node.refused:
			delete(t.nodes, ip)
		case node.named && !had:
			t.nodes[ip] = known{contact: node.contact, learned: now}
		}
	}
	k := keptTable{V: keptVersion}
	nodes := make([]known, 0, len(t.nodes))
	for _, node := range t.nodes {
		nodes = append(nodes, node)
	}
	// The nodes heard last first, then those a list named last; one order for one moment.
	slices.SortFunc(nodes, func(a, b known) int {
		return cmp.Or(b.heard.Compare(a.heard), b.learned.Compare(a.learned), slices.Compare(a.id[:], b.id[:]))
	})
	for _, node := range nodes[:min(len(nodes), maxKept)] {
		kn := keptNode{ID: node.id.String(), At: node.addr.String(), Kad: int(node.version)}
		if !node.heard.IsZero() {
			kn.Heard = node.heard.Unix()
		}
		if !node.learned.IsZero() {
			kn.Learned = node.learned.Unix()
		}
		k.Nodes = append(k.Nodes, kn)
	}
	var stored []byte // nothing left to keep: an empty value removes the key
	if len(k.Nodes) > 0 {
		if stored, err = json.Marshal(k); err != nil {
			return 0, false // nothing here holds what JSON cannot write
		}
	}
	if err := n.host.Store(keptKey, stored, now.Add(keptFor)); err != nil {
		sdk.Tracef(out, "strata could not keep Kad's nodes for the next time (%v).", err)
		return 0, false
	}
	return len(k.Nodes), true
}
