package bittorrent

// What the plugin keeps from one call to the next and from one run of strata to the next:
// through its host (Host.Store, Host.Load) and in no variable, so that it remembers the
// same linked into strata, built as a file, and after a restart. Four things:
//
//   - a row's wish to be left alone (fetch.go, by sdk.Rest);
//   - what a tracker said about a torrent, for as long as that tracker wants between two
//     questions about one (min_request_interval), and beyond it while the answer left
//     open whether a copy is gone, until the torrent was asked about alone;
//   - nodes of the DHT that answered, to start the next walk from (dht.go);
//   - the descriptions of torrents that were read from peers (peer.go), so that nobody is
//     asked for one twice.
//
// All are a memory and no record: without them the plugin answers the same, only less
// politely, slower, or once more through peers. A value is read back as a stranger's: what
// was cut short, is of another version or says what this plugin would not have written is
// nothing kept. A store that cannot be read or takes no more costs a line in the trace,
// never an answer.

import (
	"cmp"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// heardVersion is the form of what is kept of a tracker's answers.
	heardVersion = 1
	// maxHeard bounds the answers kept of one tracker: three requests' worth. Beyond it
	// the answer heard longest ago makes room, and its torrent is asked about again
	// sooner than the tracker wanted. One value then stays under 64 KiB.
	maxHeard = 128
	// openKept is how long an answer is kept that left open whether a copy is gone, past
	// the time the tracker wanted: longer than the seven days after which strata checks a
	// file again, so that the next check asks about that torrent alone. An answer that
	// left nothing open ends with the tracker's time.
	openKept = 30 * 24 * time.Hour
)

// keptAnswer is one answer as it is written: a torrent, what the tracker said of it, when,
// and until when it wanted no further question about it. Times are seconds since 1970.
type keptAnswer struct {
	Hash       string `json:"h"`
	Listed     bool   `json:"l,omitempty"`
	Complete   int    `json:"c,omitempty"`
	Incomplete int    `json:"i,omitempty"`
	Name       string `json:"n,omitempty"`
	At         int64  `json:"at"`
	Until      int64  `json:"until"`
	Open       bool   `json:"o,omitempty"`
}

type keptHeard struct {
	V    int          `json:"v"`
	Said []keptAnswer `json:"said"`
}

// heardKey is the key of everything one tracker said: "heard/" and the SHA-256 of the row
// and its host. A row that is given another address is another tracker, which said
// nothing. Hashed, so that a key is short whatever a row is called. One key for a tracker
// and not one for each torrent: nothing lists a plugin's keys, so keys of their own would
// have no bound.
func heardKey(t tracker) string {
	sum := sha256.Sum256([]byte(t.row.ID + "\x00" + t.host))
	return "heard/" + hex.EncodeToString(sum[:])
}

// ends is the time from which an answer is worth nothing.
func (a answer) ends() time.Time {
	if a.open {
		return a.until.Add(openKept)
	}
	return a.until
}

// recall returns what a tracker said about torrents, as far as that is still worth
// knowing: until the time it wants between two questions is over, and beyond it where the
// answer left open whether the tracker knows the torrent, which a question about that
// torrent alone then settles.
func (n *network) recall(out sdk.Sink, t tracker) map[infohash]answer {
	heard, _ := n.heardOf(out, t)
	return heard
}

// heardOf reads what is kept of a tracker; kept says that something lies under its key.
func (n *network) heardOf(out sdk.Sink, t tracker) (heard map[infohash]answer, kept bool) {
	heard = map[infohash]answer{}
	value, err := n.host.Load(heardKey(t))
	if err != nil {
		sdk.Tracef(out, "What strata kept of the answers of %s cannot be read (%v): it asks as if for the first time.", t.host, err)
		return heard, false
	}
	var k keptHeard
	if len(value) == 0 || json.Unmarshal(value, &k) != nil || k.V != heardVersion {
		return heard, len(value) > 0
	}
	now := n.host.Now()
	for _, said := range k.Said {
		hash, err := parseHex(said.Hash)
		a := answer{listed: said.Listed, complete: said.Complete, incomplete: said.Incomplete, name: tidy(said.Name, 200),
			at: time.Unix(said.At, 0), until: time.Unix(said.Until, 0), open: said.Open}
		// Only what remember writes: a time the tracker may ask for, heard no later than
		// now, with counts that are counts.
		wanted := a.until.Sub(a.at)
		if err != nil || len(said.Hash) != 2*len(hash) || wanted <= 0 || wanted > longestInterval || a.at.After(now) ||
			a.complete < 0 || a.incomplete < 0 || !a.ends().After(now) {
			continue
		}
		heard[hash] = a
	}
	return heard, true
}

// remember keeps what a tracker said about each torrent for as long as it wants between
// two questions about one; an answer of a tracker that wants no such time is not kept,
// and ends what was kept of that torrent. Calls of one run take turns here; two files at
// once, or two runs, can both load and store, and what the later one stored stays: the
// other's torrents are then asked about again, sooner than the tracker wanted.
func (n *network) remember(out sdk.Sink, t tracker, said map[infohash]answer) {
	n.keeping.Lock()
	defer n.keeping.Unlock()
	heard, kept := n.heardOf(out, t)
	changed := false
	for hash, a := range said {
		if a.until.After(a.at) {
			heard[hash], changed = a, true
		} else if _, was := heard[hash]; was {
			delete(heard, hash)
			changed = true
		}
	}
	if !changed && !kept {
		return
	}
	hashes := make([]infohash, 0, len(heard))
	for hash := range heard {
		hashes = append(hashes, hash)
	}
	// The newest first, and one order for answers of one moment.
	slices.SortFunc(hashes, func(a, b infohash) int {
		return cmp.Or(heard[b].at.Compare(heard[a].at), cmp.Compare(a.String(), b.String()))
	})
	k := keptHeard{V: heardVersion}
	var until time.Time
	for _, hash := range hashes[:min(len(hashes), maxHeard)] {
		a := heard[hash]
		k.Said = append(k.Said, keptAnswer{Hash: hash.String(), Listed: a.listed, Complete: a.complete, Incomplete: a.incomplete,
			Name: a.name, At: a.at.Unix(), Until: a.until.Unix(), Open: a.open})
		if a.ends().After(until) {
			until = a.ends()
		}
	}
	var value []byte // nothing left to keep: an empty value removes the key
	if len(k.Said) > 0 {
		var err error
		if value, err = json.Marshal(k); err != nil {
			return // nothing here holds what JSON cannot write
		}
	}
	if err := n.host.Store(heardKey(t), value, until); err != nil {
		sdk.Tracef(out, "strata could not keep what %s said for the next time (%v).", t.host, err)
	}
}

const (
	// nodesKey holds every node of the DHT that is kept, under one key: they change
	// together, at the end of a walk.
	nodesKey     = "dht/nodes"
	nodesVersion = 1
	// maxNodes bounds the nodes kept: those of some ten walks, of which each leaves
	// twenty or so that answered and count. The ones heard last stay.
	maxNodes = 256
	// nodesKept is how long a node is kept that was not heard again: a day longer than
	// the seven after which strata checks a file again, so that the next check starts
	// from nodes and not from the routers. A node that is asked and says nothing is
	// dropped, and a walk whose first eight kept nodes say nothing drops them all and
	// asks the routers.
	nodesKept = 8 * 24 * time.Hour
)

// keptNode is one node as it is written: its id in hexadecimal, its address, and when it
// was last heard, in seconds since 1970.
type keptNode struct {
	ID   string `json:"i"`
	Addr string `json:"a"`
	At   int64  `json:"t"`
}

type keptNodes struct {
	V     int        `json:"v"`
	Nodes []keptNode `json:"nodes"`
}

// knownNode is a node that is kept.
type knownNode struct {
	dhtNode
	at time.Time
}

// recallNodes returns the nodes kept to start a walk from, the ones heard last first.
func (n *network) recallNodes(out sdk.Sink) []knownNode {
	value, err := n.host.Load(nodesKey)
	if err != nil {
		sdk.Tracef(out, "What strata kept of the DHT's nodes cannot be read (%v): it gets in through the routers.", err)
		return nil
	}
	var k keptNodes
	if len(value) == 0 || json.Unmarshal(value, &k) != nil || k.V != nodesVersion {
		return nil
	}
	now := n.host.Now()
	var known []knownNode
	for _, kept := range k.Nodes[:min(len(k.Nodes), maxNodes)] {
		id, err := parseHex(kept.ID)
		addr, addrErr := netip.ParseAddrPort(kept.Addr)
		at := time.Unix(kept.At, 0)
		// Only what rememberNodes writes: an id, an IPv4 address with a port, heard no
		// later than now and not too long ago.
		if err != nil || addrErr != nil || !addr.Addr().Is4() || addr.Port() == 0 || at.After(now) || now.Sub(at) >= nodesKept {
			continue
		}
		known = append(known, knownNode{dhtNode{nodeID(id), addr}, at})
	}
	return known
}

// rememberNodes keeps the nodes that answered in this call, beside those kept before that
// were not asked: one that was asked and said nothing is dropped. Two calls at once can
// both load and store, and what the later one stored stays; the other's nodes are then
// found again by a walk.
func (n *network) rememberNodes(out sdk.Sink, before []knownNode, heard map[netip.AddrPort]nodeID, gone map[netip.AddrPort]bool) {
	if len(heard) == 0 && len(gone) == 0 {
		return
	}
	now := n.host.Now()
	all := make([]knownNode, 0, len(before)+len(heard))
	for _, node := range before {
		if _, again := heard[node.addr]; !again && !gone[node.addr] {
			all = append(all, node)
		}
	}
	for addr, id := range heard {
		all = append(all, knownNode{dhtNode{id, addr}, now})
	}
	slices.SortFunc(all, func(a, b knownNode) int {
		return cmp.Or(b.at.Compare(a.at), a.addr.Compare(b.addr))
	})
	k := keptNodes{V: nodesVersion}
	var until time.Time
	for _, node := range all[:min(len(all), maxNodes)] {
		k.Nodes = append(k.Nodes, keptNode{ID: hex.EncodeToString(node.id[:]), Addr: node.addr.String(), At: node.at.Unix()})
	}
	var value []byte // nobody left: an empty value removes the key
	if len(k.Nodes) > 0 {
		until = all[0].at.Add(nodesKept)
		var err error
		if value, err = json.Marshal(k); err != nil {
			return
		}
	}
	if err := n.host.Store(nodesKey, value, until); err != nil {
		sdk.Tracef(out, "strata could not keep the DHT's nodes for the next time (%v).", err)
	}
}

const (
	// infoPart is the most bytes of a description under one key: what one value holds.
	infoPart     = sdk.StoreValueLimit
	infoVersion  = 1
	infoIndexKey = "info/index"
	// maxInfos and maxInfoBytes bound the descriptions kept, in number and in bytes: most
	// are some tens of kilobytes, the largest ten megabytes. Beyond either, the one kept
	// longest makes room and is read from peers again if it is ever wanted.
	maxInfos     = 64
	maxInfoBytes = 20 << 20
	// infoKept is how long a description is kept. It never changes, being what its
	// infohash is the hash of: the time only ends what a torrent nobody follows any more
	// takes up. Ninety days, as long as plugins/usenet keeps what a post's proofs said.
	infoKept = 90 * 24 * time.Hour
)

// keptInfo is one description in the list of those kept: its torrent, its bytes, and when
// it was read.
type keptInfo struct {
	Hash string `json:"h"`
	Size int    `json:"n"`
	At   int64  `json:"at"`
}

type keptIndex struct {
	V    int        `json:"v"`
	Kept []keptInfo `json:"kept"`
}

// infoKey is the key of one part of a kept description: the parts are the description as
// it came, cut where a value ends.
func infoKey(hash infohash, part int) string {
	return "info/" + hash.String() + "/" + strconv.Itoa(part)
}

// recallDescription returns the description of a torrent if it is kept. What is kept is
// the description itself, so reading it back is held to what reading it from a peer is:
// its SHA-1 is the infohash, or nothing is kept.
func (n *network) recallDescription(out sdk.Sink, hash infohash) *description {
	var raw []byte
	for part := 0; part*infoPart < maxDescription; part++ {
		value, err := n.host.Load(infoKey(hash, part))
		if err != nil {
			sdk.Tracef(out, "Whether strata kept the description of %s cannot be read (%v).", hash, err)
			return nil
		}
		raw = append(raw, value...)
		if len(value) < infoPart {
			break
		}
	}
	if len(raw) == 0 || sha1.Sum(raw) != hash {
		return nil
	}
	d, err := readDescription(raw)
	if err != nil {
		return nil
	}
	return d
}

// rememberDescription keeps a description that was read from a peer, and lets the one
// kept longest go where there are too many.
func (n *network) rememberDescription(out sdk.Sink, hash infohash, raw []byte) {
	n.keeping.Lock()
	defer n.keeping.Unlock()
	now := n.host.Now()
	until := now.Add(infoKept)
	fail := func(err error) {
		sdk.Tracef(out, "strata could not keep the description of %s (%v): it is read from peers again the next time.", hash, err)
	}
	var index keptIndex
	value, err := n.host.Load(infoIndexKey)
	if err != nil {
		fail(err)
		return
	}
	if json.Unmarshal(value, &index) != nil || index.V != infoVersion {
		index = keptIndex{}
	}
	kept := []keptInfo{{Hash: hash.String(), Size: len(raw), At: now.Unix()}}
	total := len(raw)
	for _, k := range index.Kept {
		other, err := parseHex(k.Hash)
		if err != nil || other == hash || k.Size < 1 || k.Size > maxDescription || !time.Unix(k.At, 0).Add(infoKept).After(now) {
			continue // not what this function writes, or ended by its time
		}
		if len(kept) == maxInfos || total+k.Size > maxInfoBytes {
			for part := 0; part*infoPart < k.Size; part++ {
				if err := n.host.Store(infoKey(other, part), nil, time.Time{}); err != nil {
					fail(err)
					return
				}
			}
			continue
		}
		kept, total = append(kept, k), total+k.Size
	}
	for part := 0; part*infoPart < len(raw); part++ {
		if err := n.host.Store(infoKey(hash, part), raw[part*infoPart:min(len(raw), (part+1)*infoPart)], until); err != nil {
			fail(err)
			return
		}
	}
	if len(raw)%infoPart == 0 {
		// A last part that is full is followed by none: recallDescription reads until a
		// part is shorter than a part can be.
		if err := n.host.Store(infoKey(hash, len(raw)/infoPart), nil, time.Time{}); err != nil {
			fail(err)
			return
		}
	}
	if value, err = json.Marshal(keptIndex{V: infoVersion, Kept: kept}); err == nil {
		err = n.host.Store(infoIndexKey, value, until)
	}
	if err != nil {
		fail(err)
	}
}
