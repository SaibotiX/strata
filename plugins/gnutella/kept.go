package gnutella

// What the plugin keeps from one call to the next and from one run of strata to the next:
// through its host (Host.Store, Host.Load) and in no variable, so that it remembers the
// same linked into strata, built as a file, and after a restart. Three things:
//
//   - the ultrapeers that answered, under the key "ultrapeers": where a search gets in
//     without asking a cache again, and, since most of them are nodes of the DHT too,
//     where a lookup starts that knows no node yet;
//   - the nodes of the DHT that answered, under the key "nodes": where a lookup starts;
//     and beside them the addresses that stayed silent, which the others go on naming
//     for a while and which a lookup then does not wait for again;
//   - whom to leave alone and until when (pace.go, by sdk.Rest): an address that was
//     pinged, an ultrapeer that was connected to, one that said it is full or banned strata.
//
// The first two are a memory and no record: without them the plugin gets in through its
// rows, only slower. Each is read back as a stranger's: what was cut short, is of another
// version or says what this plugin would not have written is nothing kept. A store that
// cannot be read or takes no more costs a line in the trace, never an answer. Nothing here
// is a transaction: two calls at once each store what they heard, and what the later one
// stored stays, so the other's news is heard again at the next call.
//
// Addresses of other people's computers lie here and nowhere else: not in a locator, a
// memo, a title or a line of the conversation.

import (
	"cmp"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"time"
)

const (
	// keptVersion is the form of both lists.
	keptVersion = 1
	// keyUltrapeers and keyNodes are the two keys.
	keyUltrapeers = "ultrapeers"
	keyNodes      = "nodes"
	// maxUltrapeers bounds the ultrapeers kept: one pong's worth of hosts, 30. A search
	// connects to two.
	maxUltrapeers = 30
	// maxNodes bounds the nodes kept. A lookup asks the 20 nearest and 60 at most.
	maxNodes = 60
	// maxRowName is the longest address of a row that is kept beside an ultrapeer: a name
	// in the name system has 253 characters at most, and a port five.
	maxRowName = 260
	// keptFor is how long an ultrapeer or a node is kept that was not heard again. No
	// program of the network names a time: gtk-gnutella keeps its hosts from run to run.
	// Two weeks, since what is kept is asked before it is trusted: an ultrapeer is pinged
	// before it is connected to, and a node that stays silent costs a lookup three
	// seconds and is then forgotten.
	keptFor = 14 * 24 * time.Hour
	// silentFor is how long a node of the DHT that stayed silent is not asked again. The
	// others name a node that left for at least that long: gtk-gnutella drops a node from
	// its table after five timeouts in a row and probes it every five minutes at the
	// fastest. Waiting again for each such node would make a walk that finds nothing take
	// many seconds.
	silentFor = 25 * time.Minute
	// maxSilent bounds the silent addresses kept: what one walk can ask.
	maxSilent = maxAsked
	// lookupRest is how long a node may take two lookups from one address apart: one every
	// 10 seconds for a key that is not near it, and the second is dropped without a word.
	// A walk that begins sooner after the
	// one before does not take silence for absence.
	lookupRest = 10 * time.Second
)

// ultrapeer is a host that said it is an ultrapeer.
type ultrapeer struct {
	addr   netip.AddrPort
	heard  time.Time // when it last answered a ping or took strata as a leaf
	room   int       // leaves it said it has room for, the last time
	worked time.Time // when it last took strata as a leaf; zero for never
	dht    bool      // it said it is an active node of the DHT: a lookup can start at it
	// row is the address of the row this ultrapeer answered as, where that row is written
	// by name: the name and this address are then one host, which answers one ping a
	// minute however it is addressed (pace.go). Empty for everybody the network named.
	row string
}

// node is a member of the DHT that answered.
type node struct {
	addr  netip.AddrPort
	id    kuid
	heard time.Time
}

type keptUltrapeer struct {
	Addr   string `json:"a"`
	Heard  int64  `json:"h"` // seconds since 1970
	Room   int    `json:"r,omitempty"`
	Worked int64  `json:"w,omitempty"`
	DHT    bool   `json:"d,omitempty"`
	Row    string `json:"n,omitempty"` // a row's address by name, as rowAddress writes it
}

type keptNode struct {
	Addr  string `json:"a"`
	ID    string `json:"id"` // 40 hex
	Heard int64  `json:"h"`
}

// keptSilent is an address of the DHT that was asked and stayed silent.
type keptSilent struct {
	Addr string `json:"a"`
	At   int64  `json:"t"` // seconds since 1970
}

type keptList struct {
	V          int             `json:"v"`
	Ultrapeers []keptUltrapeer `json:"ultrapeers,omitempty"`
	Nodes      []keptNode      `json:"nodes,omitempty"`
	Silent     []keptSilent    `json:"silent,omitempty"`
}

// load reads one of the two lists. A store that cannot be read is said once in the trace,
// and the call goes on through its rows.
func (c *call) load(key string) keptList {
	value, err := c.n.host.Load(key)
	if err != nil {
		c.unreadable(err)
		return keptList{}
	}
	var k keptList
	if len(value) == 0 || json.Unmarshal(value, &k) != nil || k.V != keptVersion {
		return keptList{}
	}
	return k
}

// fresh says whether a time that was kept is one this plugin would have written: not in
// the future, and not older than what is kept.
func fresh(at, now time.Time) bool {
	return !at.After(now) && now.Sub(at) < keptFor
}

// ultrapeers returns the ultrapeers kept, the one heard last first.
func (c *call) ultrapeers() []ultrapeer {
	now := c.n.host.Now()
	var list []ultrapeer
	for _, k := range c.load(keyUltrapeers).Ultrapeers {
		addr, err := netip.ParseAddrPort(k.Addr)
		u := ultrapeer{addr: addr, heard: time.Unix(k.Heard, 0), room: k.Room, dht: k.DHT}
		if k.Worked != 0 {
			u.worked = time.Unix(k.Worked, 0)
		}
		if err != nil || addr.Port() == 0 || !fresh(u.heard, now) || u.worked.After(now) || k.Room < 0 || k.Room > 255 {
			continue
		}
		if name, err := rowAddress(k.Row); err == nil && name == k.Row && len(name) <= maxRowName {
			u.row = name
		}
		list = append(list, u)
		if len(list) == maxUltrapeers {
			break
		}
	}
	sortUltrapeers(list)
	return list
}

// sortUltrapeers puts first the ultrapeers that took strata as a leaf before, the latest
// of them first, and then those heard last; one order for equals, so that a call is the
// same call whatever order a map was read in.
func sortUltrapeers(list []ultrapeer) {
	slices.SortFunc(list, func(a, b ultrapeer) int {
		return cmp.Or(b.worked.Compare(a.worked), b.heard.Compare(a.heard), a.addr.Compare(b.addr))
	})
}

// keepUltrapeers stores the ultrapeers a call knows after it: those it heard, and of
// those kept before the ones it did not ask. One that was asked and stayed silent is
// left out.
func (c *call) keepUltrapeers(list []ultrapeer) {
	sortUltrapeers(list)
	k := keptList{V: keptVersion}
	var until time.Time
	seen := map[netip.AddrPort]bool{}
	for _, u := range list {
		if seen[u.addr] || len(k.Ultrapeers) == maxUltrapeers {
			continue
		}
		seen[u.addr] = true
		kept := keptUltrapeer{Addr: u.addr.String(), Heard: u.heard.Unix(), Room: u.room, DHT: u.dht, Row: u.row}
		if !u.worked.IsZero() {
			kept.Worked = u.worked.Unix()
		}
		k.Ultrapeers = append(k.Ultrapeers, kept)
		if end := u.heard.Add(keptFor); end.After(until) {
			until = end
		}
	}
	c.store(keyUltrapeers, k, len(k.Ultrapeers), until)
}

// nodes returns the nodes of the DHT kept, the one heard last first, and the addresses
// that stayed silent within the last 25 minutes, each with when.
func (c *call) nodes() ([]node, map[netip.AddrPort]time.Time) {
	now := c.n.host.Now()
	var list []node
	kept := c.load(keyNodes)
	silent := map[netip.AddrPort]time.Time{}
	for _, k := range kept.Silent {
		addr, err := netip.ParseAddrPort(k.Addr)
		at := time.Unix(k.At, 0)
		if err == nil && !at.After(now) && now.Sub(at) < silentFor && len(silent) < maxSilent {
			silent[addr] = at
		}
	}
	for _, k := range kept.Nodes {
		addr, err := netip.ParseAddrPort(k.Addr)
		raw, hexErr := hex.DecodeString(k.ID)
		nd := node{addr: addr, heard: time.Unix(k.Heard, 0)}
		if err != nil || hexErr != nil || len(raw) != len(nd.id) || addr.Port() == 0 || !fresh(nd.heard, now) {
			continue
		}
		copy(nd.id[:], raw)
		list = append(list, nd)
		if len(list) == maxNodes {
			break
		}
	}
	sortNodes(list)
	return list, silent
}

func sortNodes(list []node) {
	slices.SortFunc(list, func(a, b node) int {
		return cmp.Or(b.heard.Compare(a.heard), a.addr.Compare(b.addr))
	})
}

// keepNodes stores the nodes a call knows after it: those that answered, and of those kept
// before the ones it did not ask; and the addresses that stayed silent, each until 25
// minutes after it did.
func (c *call) keepNodes(list []node, silent map[netip.AddrPort]time.Time) {
	sortNodes(list)
	k := keptList{V: keptVersion}
	var until time.Time
	seen := map[netip.AddrPort]bool{}
	for addr, at := range silent {
		k.Silent = append(k.Silent, keptSilent{Addr: addr.String(), At: at.Unix()})
		if end := at.Add(silentFor); end.After(until) {
			until = end
		}
	}
	slices.SortFunc(k.Silent, func(a, b keptSilent) int { return cmp.Or(cmp.Compare(b.At, a.At), cmp.Compare(a.Addr, b.Addr)) })
	k.Silent = k.Silent[:min(len(k.Silent), maxSilent)]
	for _, nd := range list {
		if seen[nd.addr] || len(k.Nodes) == maxNodes {
			continue
		}
		seen[nd.addr] = true
		k.Nodes = append(k.Nodes, keptNode{Addr: nd.addr.String(), ID: hex.EncodeToString(nd.id[:]), Heard: nd.heard.Unix()})
		if end := nd.heard.Add(keptFor); end.After(until) {
			until = end
		}
	}
	c.store(keyNodes, k, len(k.Nodes)+len(k.Silent), until)
}

// store writes one list, or removes its key where nothing is left to keep.
func (c *call) store(key string, k keptList, entries int, until time.Time) {
	var value []byte // an empty value removes the key
	if entries > 0 {
		var err error
		if value, err = json.Marshal(k); err != nil {
			return // nothing here holds what JSON cannot write
		}
	}
	if err := c.n.host.Store(key, value, until); err != nil {
		c.unkeepable(err)
	}
}
