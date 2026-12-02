// Package gnutella is the strata network for Gnutella, the file sharing network without
// servers of 2000.
//
// The network is asked in two ways, since one question no longer travels there. By words
// strata comes to an ultrapeer as a leaf, over one connection, and the ultrapeer passes
// the question on; holders answer with hits that state a file's name, its size and its
// SHA-1. By the SHA-1 of a file strata walks the network's table of nodes (a DHT of the
// Kademlia kind) by single packets, to where the programs that share the file publish
// that they do: a question by SHA-1 put to an ultrapeer goes nowhere today, because the
// tables ultrapeers route by hold no SHA-1.
//
// strata only asks. It shares nothing, answers nothing that reaches it, says in every
// message that it cannot be reached, and contacts nobody a hit or a value names. One call
// is one socket and at most a few connections, all gone when the call returns.
//
// This file holds the manifest and the three kinds of question. way.go reads the rows,
// in.go gets in by pings (pong.go, packets.go), leaf.go is one visit to an ultrapeer,
// search.go what the hits add up to (hit.go), lookup.go the walk through the DHT (dht.go),
// wire.go and ggep.go the frames, kept.go and pace.go what lasts beyond a call.
package gnutella

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the Gnutella network.
var Plugin = sdk.Plugin{Manifest: manifest(), Open: open}

// version is the plugin's own version: what the manifest states, what the handshake names
// ("User-Agent: strata/0.1.0") and, as two numbers, what a message of the DHT carries.
const (
	version      = "0.1.0"
	versionMajor = 0
	versionMinor = 1
)

func manifest() sdk.Manifest {
	address := func(help string) []sdk.Field {
		return []sdk.Field{{Key: addressField, Label: "Address", Kind: sdk.Text, Required: true, Help: help}}
	}
	return sdk.Manifest{
		Contract: sdk.Contract,
		ID:       "gnutella",
		Version:  version,
		Name:     "Gnutella",
		// The network appeared in 2000; gtk-gnutella is one of its first programs.
		Born: 2000,
		// Who keeps it alive: the ultrapeers and the nodes of the table run gtk-gnutella.
		Summary: "A file sharing network without servers, small today and kept alive by a few programs such as gtk-gnutella: " +
			"programs pass a question by words from one to the next, and publish in a table of nodes which files they share, by SHA-1.",
		Exposure: "Every host strata pings or connects to sees your internet address: host caches, ultrapeers, and the nodes " +
			"of the table. An ultrapeer also sees the words you ask by, unencrypted, and passes them on without your address; a " +
			"node sees the SHA-1 of the file you ask about. With \"also ask by file name\" a file's name goes out as such words. " +
			"strata tells them that it cannot be reached, shares nothing and contacts nobody a hit or the table names as a holder.",
		Search: true,
		// By SHA-1 through the DHT; and by the file's name as a question by words, whose
		// hits state their SHA-1: the DHT tells of only some of the files holders answer
		// a search with.
		Locate: []string{"sha1", sdk.Label},
		Sources: []sdk.SourceKind{{
			Kind: cacheKind,
			Name: "Host cache",
			Summary: "A host that tells newcomers who is on the network, by one small packet. It is asked only when strata knows " +
				"nobody else to ask, every three minutes at most, and only when you ask: never in the background.",
			Fields: address("The cache's address with its port, like cache.example:6346."),
			// No cache ships: which one strata asks is the user's to choose and enter.
		}, {
			Kind: hostKind,
			Name: "Gnutella host",
			Summary: "A computer on the network that you know: your own gtk-gnutella, or a friend's. It is pinged like a cache, " +
				"and a question by words is put to it first if it is an ultrapeer. It is asked only when you ask, never in the background.",
			Fields: address("The host's address with its port, like 203.0.113.5:6346."),
		}},
		NeedsSource: true,
		// The two ways of asking, which are no rows: what people read where a copy or a
		// failure stands under one of the two fixed words.
		SourceWords: map[string]string{sourceSearch: "Gnutella's search", sourceDHT: "Gnutella's DHT"},
		// A cache is pinged; a host the user names is pinged and connected to. Everybody
		// else is somebody the network named: hosts and nodes by packet, an ultrapeer by
		// connection, each on a port of its own choosing.
		Reach: []string{
			"udp:setting:" + cacheKind + "." + addressField,
			"udp:setting:" + hostKind + "." + addressField,
			"setting:" + hostKind + "." + addressField,
			"udp:public",
			"public",
		},
		// Not while nobody watches. A check of one file by its name costs two connections to
		// ultrapeers that count every connection of an address and ban above two a minute,
		// where the network's own programs connect once and stay for hours. A lookup in
		// the DHT alone would cost no connection, but the contract has one switch for a
		// network and tells a plugin nothing of who watches.
		Pace: sdk.Pace{Unattended: false},
		// No patience of its own: a question gathers hits for 30 seconds, no later than 40
		// seconds into its call, and then has two seconds for its goodbye: 42 seconds at the
		// latest, of the 45 every question has. The fullest question, by bytes and by name at
		// once, fits within that.
	}
}

// network is Gnutella, switched on. It holds no connection, no socket and no state: two
// calls at one moment meet in the host's store alone (pace.go).
type network struct {
	sdk.Unsupported // no hand-off: a locator is a magnet link, which Gnutella's programs open
	host            sdk.Host
}

func open(h sdk.Host) (sdk.Network, error) { return &network{host: h}, nil }

// call is one question to the network: what every step of it needs, and what is said
// once.
type call struct {
	n     *network
	ctx   context.Context
	out   sdk.Sink
	began time.Time
	rows  []way
	// mu guards entry.known and entry.failed, which the visits of a search change side by
	// side.
	mu    sync.Mutex
	entry *entry
	// A store that fails is said once for reading and once for keeping, however often it
	// is asked.
	unread, unkept sync.Once
	// packetless says that the host hands out no socket for packets (socket).
	packetless bool
}

func (n *network) begin(ctx context.Context, out sdk.Sink) (*call, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c := &call{n: n, ctx: ctx, out: out, began: n.host.Now()}
	c.rows = c.ways()
	if len(c.rows) == 0 {
		return nil, fmt.Errorf("%w: no way into Gnutella is switched on; switch on a host cache, or add a Gnutella host you know", sdk.ErrNotReady)
	}
	return c, nil
}

func (c *call) unreadable(err error) {
	c.unread.Do(func() {
		sdk.Tracef(c.out, "What strata kept of Gnutella cannot be read (%v): it asks as if for the first time.", err)
	})
}

func (c *call) unkeepable(err error) {
	c.unkept.Do(func() {
		sdk.Tracef(c.out, "strata could not keep what it learned of Gnutella for the next time (%v).", err)
	})
}

// contain turns a fault in a goroutine of the plugin's own into a failure the core can
// show. The core guards the goroutine it calls a plugin on, but not those a plugin starts,
// where a panic would take strata down with it.
func (c *call) contain() {
	if fault := recover(); fault != nil {
		c.out.Failed(sourceSearch, fmt.Errorf("the gnutella plugin broke while asking (%v): a fault in the plugin, not in what was asked", fault))
	}
}

// socket opens the socket of a call. Where the host hands out none, as under a transport
// that carries connections alone, the call goes on without: the DHT is then not asked,
// and nobody is pinged before a connection. A host the user named and an ultrapeer that
// is kept are connected to all the same; a cache, which only a packet asks, leads nowhere.
func (c *call) socket() *socket {
	sock, err := newSocket(c.n.host)
	if err != nil {
		c.packetless = true
		sdk.Tracef(c.out, "strata can send no single packets here (%v): nobody is pinged, and the DHT is not asked.", err)
		return nil
	}
	return sock
}

// Search puts a question by words to ultrapeers and reports one copy for each SHA-1 the
// hits state. A search that ends without one proves nothing.
func (n *network) Search(ctx context.Context, q sdk.Query, out sdk.Sink) error {
	c, err := n.begin(ctx, out)
	if err != nil {
		return err
	}
	text, err := words(q.Text)
	if err != nil {
		return err
	}
	sock := c.socket()
	e := c.getIn(sock, wanted{hosts: true})
	if sock != nil {
		sock.close() // before anybody is connected to: nothing more is asked by packet
	}
	c.entry = e
	found := newGathered()
	took := c.byWords(e, text, found)
	c.keepEntry(e)
	c.failures(e)
	if took == 0 {
		return c.noWayIn(e, "by words")
	}
	limit := q.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	files := found.sorted()
	for i, f := range files {
		if i == limit {
			break
		}
		out.Found(f.sighting("the search"))
	}
	said := "< " + found.summary()
	if len(files) > limit {
		said += fmt.Sprintf("; %d reported, those most programs answered with", limit)
	}
	sdk.Tracef(out, "%s", said)
	if len(files) == 0 {
		sdk.Unsure(out, sourceSearch)
	}
	return ctx.Err()
}

// byWords visits ultrapeers with one question and says how it went.
func (c *call) byWords(e *entry, text string, found *gathered) int {
	if len(e.doors) == 0 {
		sdk.Tracef(c.out, "No ultrapeer with room for a leaf is known: the question by words cannot be put.")
		return 0
	}
	sdk.Tracef(c.out, "> asking %s for %q", count(min(len(e.doors), sideBySide), "ultrapeer", "ultrapeers"), text)
	return c.visits(e, text, found)
}

// Locate asks who shares exactly the bytes of one file: the DHT by the file's SHA-1, and
// where the file's name may be told, ultrapeers by that name, of whose hits only those
// with the file's SHA-1 are a copy. A copy known before is asked about the same way and is
// never reported gone: nobody here can say "no".
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	c, err := n.begin(ctx, out)
	if err != nil {
		return err
	}
	keys := keysOf(f)
	if len(keys) == 0 {
		return fmt.Errorf("%w: Gnutella is asked by a file's SHA-1, and was given none", sdk.ErrUnsupported)
	}
	// The file's name is asked for only beside the file's own SHA-1: a hit is held against
	// that, and without it no hit would be a copy.
	own := strings.ToLower(f.Name("sha1"))
	text := ""
	if own != "" && f.Label != "" {
		text, _ = words(f.Label) // a name too short to ask by is not asked by
	}

	sock := c.socket()
	if sock == nil && text == "" {
		return fmt.Errorf("%w: a file is looked up in Gnutella's DHT by single packets, and strata can send none here; its name could be asked for at ultrapeers, were it allowed to be told", sdk.ErrUnsupported)
	}
	from, quiet := c.nodes()
	// Where too few nodes are kept, the walk also starts at the ultrapeers that are kept
	// and said they are nodes of the DHT: nobody need be pinged for that.
	var seeds []netip.AddrPort
	if len(from) < enoughContacts {
		for _, u := range c.ultrapeers() {
			if u.dht {
				seeds = append(seeds, u.addr)
			}
		}
	}
	want := wanted{hosts: text != "", contacts: sock != nil && len(from)+len(seeds) < enoughContacts}
	e := newEntry()
	asked := want.hosts || want.contacts
	if asked {
		e = c.getIn(sock, want)
	}
	c.entry = e
	contacts := append(seeds, e.contacts...)

	// The question by words runs beside the walk: it takes its thirty seconds either way.
	found := newGathered()
	took := 0
	var searching sync.WaitGroup
	if text != "" {
		searching.Go(func() {
			defer c.contain()
			took = c.byWords(e, text, found)
		})
	}

	reported, reached := 0, false
	if sock != nil && len(from)+len(contacts) == 0 {
		sdk.Tracef(out, "No node of the DHT is known to start from: the DHT is not asked.")
		sock.close()
	} else if sock != nil {
		for i, key := range keys {
			// A node drops a second lookup inside ten seconds without a word: only a walk
			// that begins later than that after the one before takes silence for absence.
			apart := c.claim("walk", lookupRest) == 0
			w := c.lookup(sock, key, from, contacts, quiet)
			if i == 0 && w.answers == 0 && !want.contacts {
				// Nobody strata kept is there any more: in through the rows, once.
				again := c.getIn(sock, wanted{contacts: true})
				c.mu.Lock()
				for id, err := range again.failed {
					e.failed[id] = err
				}
				if e.resting == 0 || (again.resting > 0 && again.resting < e.resting) {
					e.resting = again.resting
				}
				c.mu.Unlock()
				from, contacts = nil, again.contacts
				if len(contacts) > 0 {
					quiet = w.silentNodes(false)
					w = c.lookup(sock, key, nil, contacts, quiet)
					apart = false
				}
			}
			from, quiet = w.heardNodes(from), w.silentNodes(apart)
			if s, ok := w.sighting(); ok {
				reported++
				out.Found(s)
			}
			reached = reached || w.answers > 0
		}
		c.keepNodes(from, quiet)
		sock.close()
	}
	searching.Wait()

	if asked {
		c.keepEntry(e) // who answered a ping, and who took strata as a leaf
	}
	if text != "" {
		others := 0
		for _, file := range found.sorted() {
			if file.sha1 != own {
				others++
				continue
			}
			reported++
			out.Found(file.sighting("a search for the file's name"))
		}
		if took > 0 {
			said := "< " + found.summary()
			if others > 0 {
				said += fmt.Sprintf("; %s under that name %s other bytes, and no copy", count(others, "file", "files"), plural(others, "is", "are"))
			}
			sdk.Tracef(out, "%s", said)
		}
	}
	c.failures(e)
	switch {
	case reported > 0:
	case reached || took > 0:
		// Asked where an answer would be, and none came: that proves nothing.
		if reached {
			sdk.Unsure(out, sourceDHT)
		}
		if took > 0 {
			sdk.Unsure(out, sourceSearch)
		}
	default:
		return c.noWayIn(e, "about a file")
	}
	return ctx.Err()
}

// keysOf returns the SHA-1s a call looks up: the file's own, and those of copies known
// under another, which a file can have that was followed before strata read its bytes.
func keysOf(f sdk.File) []kuid {
	var keys []kuid
	add := func(text string) {
		raw, err := hex.DecodeString(text)
		var key kuid
		if err != nil || len(raw) != len(key) || len(keys) == maxKeys {
			return
		}
		copy(key[:], raw)
		for _, known := range keys {
			if known == key {
				return
			}
		}
		keys = append(keys, key)
	}
	for _, name := range f.Names {
		if name.Scheme == "sha1" {
			add(name.Value)
		}
	}
	for _, known := range f.Known {
		if text, ok := strings.CutPrefix(known.Locator, "magnet:?xt=urn:sha1:"); ok {
			if name, err := sdk.NameFromBase32("sha1", text); err == nil {
				add(name.Value)
			}
		}
	}
	return keys
}

// Check pings every row once and says what each is. It connects to nobody: a connection
// counts at an ultrapeer, against the next question. A row that was pinged too lately is
// left alone, and the answer says for how much longer. What a row said is kept, as a
// question keeps it: the question that follows may not ping the row again so soon, and
// knows it by what it said here.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	c, err := n.begin(ctx, out)
	if err != nil {
		return err
	}
	sock := c.socket()
	if sock == nil {
		return fmt.Errorf("%w: Gnutella's rows are tested by a single packet, and strata can send none here", sdk.ErrUnsupported)
	}
	defer sock.close()
	a := c.asking(sock, wanted{hosts: true})
	e := a.e
	var batch []*target
	kept := c.ultrapeers()
	led := ledBy(kept)
	for _, u := range kept {
		e.known[u.addr] = &u // whom a question kept stays kept
	}
	c.entry = e
	for i := range c.rows {
		t := c.rowTarget(i, led)
		if wait := c.claimPing(t, false); wait > 0 {
			sdk.Tracef(out, "%s is not pinged: it answers one ping a minute, and strata asks a cache every three minutes at most. It is left alone for another %s.", t.addr, wait)
			e.failed[t.row.row.ID] = sdk.Paced("%s was pinged a moment ago and is left alone for another %s: a host answers one ping a minute, and a cache is asked every three minutes at most", t.addr, wait)
			continue
		}
		batch = append(batch, t)
	}
	for len(batch) > 0 {
		a.ping(batch[:min(len(batch), pingRound)])
		batch = batch[min(len(batch), pingRound):]
	}
	c.keepEntry(e)
	c.failures(e)
	return ctx.Err()
}
