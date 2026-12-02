// Package bittorrent is the strata network for BitTorrent.
//
// BitTorrent knows torrents, not files: a torrent is one description of some content, and
// its infohash names it. Nobody can be asked for words or for the bytes of a file, only
// for an infohash. strata does not join the network as a peer. It asks two kinds of
// service over HTTP, each a kind of source row with a file of its own: trackers, which say
// how many peers have all of a torrent (tracker.go), and Torznab indexers, which list
// torrents by words (torznab.go). And it asks the DHT, the table of nodes through which
// the network's programs find the peers of a torrent without a tracker, by single packets,
// once a router row names a way in (dht.go). Only where the user allows it does it
// connect to peers, to read a torrent's description and nothing else (peer.go).
//
// What is asked about: the infohashes a torrent of this one file would have if a usual
// program made it under the file's name (namer.go computes them when strata reads the
// file), the infohash in every magnet: link the user gave for the file, and every copy a
// row or the DHT showed before (magnet.go). This file holds the manifest, gathers those
// questions and puts them to every row and to the DHT at once.
package bittorrent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the BitTorrent network.
var Plugin = sdk.Plugin{Manifest: manifest, Open: open, Namers: namers}

var manifest = sdk.Manifest{
	Contract: 1,
	ID:       "bittorrent",
	Version:  "0.2.0",
	Name:     "BitTorrent",
	// "BitTorrent is a protocol for distributing files": the first client was released in
	// 2001 (BEP 3 carries the specification).
	Born: 2001,
	Summary: "The file sharing network of torrents: a torrent describes some content, and whoever has it passes " +
		"it on to the others. strata asks trackers, and the DHT through which BitTorrent programs find each other, " +
		"how many people have all of a torrent your file would be, and indexers which torrents carry its name; it " +
		"joins no torrent and fetches nothing of what a torrent holds.",
	Exposure: "Every tracker and indexer that is switched on sees your internet address and what it is asked: a " +
		"tracker the infohashes, which strata works out from your file and its name or takes from a magnet link " +
		"you gave; an indexer the words you search for, or the file's name. With a DHT router switched on, some " +
		"sixty members of the DHT, computers of strangers, see your address ask about each of those infohashes, " +
		"as a tracker does, also when strata checks your files again in the background. strata never announces " +
		"itself, so it is on no list of a torrent's peers, and it contacts no peer unless you switch on \"" +
		descriptionsLabel + "\": then up to sixteen people who share a torrent that a magnet link of yours names " +
		"see your address, and that it is strata, ask for the torrent's description.",
	Search: true,
	// btih: the infohash of a torrent of the file alone, a guess made from the file's
	// name. The label: an indexer is asked by the file's name. The infohash of a torrent of
	// version 2 could be made from btpiecesroot, and is not.
	Locate: []string{scheme, sdk.Label},
	Leads:  []string{"magnet"},
	Settings: []sdk.Field{{
		Key: descriptionsField, Label: descriptionsLabel, Kind: sdk.Toggle, Default: "false",
		Help: "strata then connects to computers of people who share the torrent of a magnet link you gave, up to " +
			"sixteen for one check, and each of them sees your internet address ask for that torrent; it reads the " +
			"torrent's description, which says what is in it so that your file can be held against it, and never " +
			"any of the content. It does so in the background too, when it checks your files again, until it has " +
			"the description, and leaves the people of one torrent alone for " + peersRestWords + " after each try.",
	}},
	// The DHT is no row: what it shows comes under one word, whichever router led in.
	SourceWords: map[string]string{dhtSource: dhtName},
	Sources:     []sdk.SourceKind{trackerKind, indexerKind, routerKind},
	// Any kind will do, and without a row of any nobody can be asked.
	NeedsSource: true,
	// A tracker and an indexer are asked at the address the user sees in the row and
	// nowhere else: the plugin makes every request from that address and follows no
	// redirect (fetch.go), a UDP tracker gets its packets at the host and port of its row
	// (trackerudp.go), and the trackers a magnet link names are never contacted. The
	// host no longer holds it to that, since the last two entries open every public
	// address: the nodes of the DHT are on any port, by packets, and so are the peers of a
	// torrent, by connection. Those are written to only from dht.go and peer.go.
	Reach: []string{"setting:" + trackerKind.Kind + ".address", "udp:setting:" + trackerKind.Kind + ".address",
		"setting:" + indexerKind.Kind + ".address",
		"udp:setting:" + routerKind.Kind + ".address", "udp:public", "public"},
	// One survey costs a row one request: a tracker one scrape with every infohash, an
	// indexer one search. A tracker may ask for a minimum time between two scrapes
	// (min_request_interval, commonly 900 seconds): four surveys an hour are what a
	// client with one torrent sends it, one scrape every fifteen minutes. Unattended: a scrape
	// is what every BitTorrent client sends a tracker with nobody watching, and every
	// row that is on is one the user switched on or added. A survey costs each node of
	// the DHT that is asked one packet for each torrent, four at most. A BitTorrent
	// program walks the DHT so for each of its torrents with nobody watching, every
	// quarter of an hour or so, and announces besides; a file of strata's is checked
	// again after seven days.
	Pace: sdk.Pace{PerHour: 4, Unattended: true},
}

const (
	// maxQuestions bounds the infohashes one survey asks every tracker about: the file's
	// guesses, of which strata makes two at most, and then its links. A copy a row showed
	// before is asked about beyond it, up to maxScrape in one request.
	maxQuestions = 16
)

// network is BitTorrent, switched on. It holds no connection: every request is the host's.
type network struct {
	sdk.Unsupported // no hand-off: the locator is the link every BitTorrent program opens
	host            sdk.Host

	// keeping lets the calls of one run take turns where one loads, changes and stores
	// what a tracker said (kept.go). It remembers nothing: everything that lasts beyond a
	// call lies in the host's store.
	keeping sync.Mutex
}

func open(h sdk.Host) (sdk.Network, error) {
	return &network{host: h}, nil
}

// errNoRow is what a call returns while nothing can be asked. The core does not call a
// network that needs a source and has none switched on (NeedsSource), so this is seen only
// where rows changed under a call; it names the way out all the same.
var errNoRow = fmt.Errorf("%w: no tracker, no indexer and no DHT router is switched on; add one, or switch one on, under Networks", sdk.ErrNotReady)

// rows returns the rows of one kind that are switched on, as they are right now.
func (n *network) rows(kind string) []sdk.Source { return n.host.Settings().Of(kind) }

// question is one torrent a tracker is asked about.
type question struct {
	hash infohash
	// via is the user's link that names this torrent, exactly as it came in.
	via string
	// own says the infohash is one of the file's guesses.
	own bool
	// known is the copy the row being asked reported before under this infohash.
	known *sdk.Sighting
}

// Locate asks every tracker about the file's guesses, the user's links and the copies
// that tracker showed before, the DHT about the same torrents and what it showed before,
// and every indexer for torrents under the file's name. None waits for another.
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	trackers, indexers, routers := n.rows(trackerKind.Kind), n.rows(indexerKind.Kind), n.rows(routerKind.Kind)
	if len(trackers)+len(indexers)+len(routers) == 0 {
		return errNoRow
	}
	general, guesses := questions(f, out)
	label := strings.TrimSpace(f.Label)
	known := n.newShelf()
	owned, left := knownCopies(f, append(trackers, indexers...), len(routers) > 0, out)
	if left > 0 {
		sdk.Tracef(out, "%d known %s not re-checked: the row that reported %s is switched off or gone.",
			left, plural(left, "copy is", "copies are"), plural(left, "it", "them"))
	}

	// While the user keeps the file's name private, the core hands over neither the name nor
	// a guess made from it, nor a copy that was found by such a guess:
	// what stays on this computer is the core's to hold back. Whatever a file comes
	// with is asked about.
	var asking sync.WaitGroup
	asked := 0 // the rows that have something to be asked
	for _, row := range trackers {
		mine := merge(general, owned[row.ID])
		if len(mine) == 0 {
			continue
		}
		asked++
		asking.Go(func() {
			defer contain(out, row.ID)
			if err := n.askTracker(ctx, out, row, mine, known); err != nil {
				out.Failed(row.ID, err)
			}
		})
	}
	if len(routers) > 0 {
		// The DHT is asked while a router row is on, and not otherwise: also not from
		// the nodes strata kept.
		if mine := merge(general, owned[dhtSource]); len(mine) > 0 {
			asked++
			asking.Go(func() {
				defer contain(out, dhtSource)
				n.walkDHT(ctx, out, routers, f, mine, known)
			})
		}
	}
	if asked == 0 && len(trackers)+len(routers) > 0 && label != "" && len(indexers) > 0 {
		who := plural(len(trackers), "The tracker is", "The trackers are")
		switch {
		case len(trackers) == 0:
			who = "The DHT is"
		case len(routers) > 0:
			who = "The trackers and the DHT are"
		}
		sdk.Tracef(out, "%s not asked: this file came without an infohash to ask by, and has no magnet link. %s", who, howToGetGuesses)
	}
	if label == "" && len(indexers) > 0 && asked > 0 {
		sdk.Tracef(out, "%s not asked: an indexer is asked by the file's name, which is kept private.",
			plural(len(indexers), "The indexer is", "The indexers are"))
	}
	if label != "" {
		share := f.Limit
		if share > 0 {
			share = max(1, share/max(1, len(indexers)))
		}
		for _, row := range indexers {
			asked++
			asking.Go(func() {
				defer contain(out, row.ID)
				if err := n.candidates(ctx, out, row, f, label, guesses, owned[row.ID], share, known); err != nil {
					out.Failed(row.ID, err)
				}
			})
		}
	}
	asking.Wait()
	// The copies of rows that waited for what the DHT's part of this call might read.
	known.report(out, f.Size)
	if err := ctx.Err(); err != nil {
		return err
	}
	if asked > 0 {
		return nil
	}
	return unaskable(len(trackers) > 0, len(routers) > 0, len(indexers) > 0, label != "")
}

// howToGetGuesses says how a file comes by its guesses. It is true linked and as a plugin
// file: the plugin is not told which way it runs.
const howToGetGuesses = "strata works the infohashes out when it reads a file, so adding the file again helps, unless " +
	"BitTorrent itself was added to this strata as a plugin file: such a plugin cannot work them out."

// unaskable is the error of a survey in which no row had anything to be asked.
func unaskable(trackers, routers, indexers, named bool) error {
	byHash := "a tracker is"
	switch {
	case trackers && routers:
		byHash = "a tracker and the DHT are"
	case routers:
		byHash = "the DHT is"
	}
	switch {
	case !trackers && !routers && !named:
		return fmt.Errorf("%w: an indexer is asked by the file's name, which is kept private; add a tracker, or switch on "+
			"a DHT router, to ask by the magnet link of a torrent", sdk.ErrUnsupported)
	case !indexers:
		return fmt.Errorf("%w: %s asked by the infohash of a torrent, and this file came without one and "+
			"has no magnet link; %s", sdk.ErrUnsupported, byHash, howToGetGuesses)
	default:
		return fmt.Errorf("%w: %s asked by the infohash of a torrent, and this file came without one and has no magnet "+
			"link; and an indexer is asked by the file's name, which is kept private", sdk.ErrUnsupported, byHash)
	}
}

// questions gathers what every tracker and the DHT are asked about: the file's guesses,
// then the user's links. guesses are the file's own infohashes, which an indexer's items are held
// against.
func questions(f sdk.File, out sdk.Sink) (general []question, guesses map[infohash]bool) {
	guesses = map[infohash]bool{}
	at := map[infohash]int{}
	left := 0
	add := func(q question) {
		switch i, asked := at[q.hash]; {
		case asked:
			if general[i].via == "" {
				general[i].via = q.via
			}
		case len(general) == maxQuestions:
			left++
		default:
			at[q.hash] = len(general)
			general = append(general, q)
		}
	}
	how := map[infohash][]string{}
	var order []infohash
	for _, name := range f.Names {
		if name.Scheme != scheme {
			continue
		}
		hash, err := parseHex(name.Value)
		if err != nil {
			sdk.Tracef(out, "One of this file's names is not asked about: it is no infohash (%v).", err)
			continue
		}
		if how[hash] == nil {
			order = append(order, hash)
		}
		how[hash] = append(how[hash], madeBy(name.Profile))
		guesses[hash] = true
		add(question{hash: hash, own: true})
	}
	for _, hash := range order {
		sdk.Tracef(out, "Asking about %s: this file under its name as a torrent %s.", hash, enumerate(how[hash]))
	}
	for _, k := range f.Known {
		if k.Source != "" {
			continue
		}
		hash, err := parseMagnet(k.Locator)
		if err != nil {
			sdk.Tracef(out, "A magnet link is not asked about: %v.", err)
			continue
		}
		if !guesses[hash] {
			sdk.Tracef(out, "Asking about %s: the torrent a magnet link of yours names.", hash)
		}
		add(question{hash: hash, via: k.Locator})
	}
	if left > 0 {
		sdk.Tracef(out, "%d further %s of this file's links %s not asked about: one survey asks about %d at most.",
			left, plural(left, "torrent", "torrents"), plural(left, "is", "are"), maxQuestions)
	}
	return general, guesses
}

// madeBy says in words which program a guess imitates.
func madeBy(profile string) string {
	switch profile {
	case profileMktorrent:
		return "made by mktorrent"
	case profileTransmission:
		return "made by Transmission 4"
	}
	return "made another way"
}

// knownCopies reads File.Known into the copies each row showed before, and the DHT under
// its own word. left counts the copies of rows that are not there to be asked, and those
// of the DHT while no router is on.
func knownCopies(f sdk.File, rows []sdk.Source, dht bool, out sdk.Sink) (owned map[string][]question, left int) {
	on := map[string]bool{dhtSource: dht}
	for _, row := range rows {
		on[row.ID] = true
	}
	owned = map[string][]question{}
	seen := map[string]bool{}
	for i, k := range f.Known {
		if k.Source == "" {
			continue // a link: among the general questions
		}
		if !on[k.Source] {
			left++
			continue
		}
		hash, err := parseMagnet(k.Locator)
		if err != nil || hash.locator() != k.Locator {
			// Not a locator this plugin makes: nothing a row could be asked about.
			out.Trace("A known copy is not re-checked: its address is not one strata wrote.")
			continue
		}
		if id := k.Source + " " + k.Locator; !seen[id] {
			seen[id] = true
			owned[k.Source] = append(owned[k.Source], question{hash: hash, known: &f.Known[i]})
		}
	}
	return owned, left
}

// merge returns the questions for one tracker: the general ones, each with the copy this
// row showed before under the same infohash, and then the row's other known copies.
func merge(general, owned []question) []question {
	mine := append([]question(nil), general...)
	at := map[infohash]int{}
	for i, q := range mine {
		at[q.hash] = i
	}
	for _, q := range owned {
		if i, asked := at[q.hash]; asked {
			mine[i].known = q.known
		} else {
			mine = append(mine, q)
		}
	}
	return mine
}

// Search asks every indexer for torrents by words. A tracker knows no words, and neither
// does the DHT.
func (n *network) Search(ctx context.Context, q sdk.Query, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	words := strings.Join(strings.Fields(q.Text), " ")
	if words == "" {
		return fmt.Errorf("%w: BitTorrent is searched by words, and was given none", sdk.ErrUnsupported)
	}
	indexers := n.rows(indexerKind.Kind)
	switch {
	case len(indexers) == 0 && len(n.rows(trackerKind.Kind))+len(n.rows(routerKind.Kind)) == 0:
		return errNoRow
	case len(indexers) == 0:
		return fmt.Errorf("%w: a tracker cannot be searched by words, and neither can the DHT; add an indexer under "+
			"Networks to search BitTorrent", sdk.ErrNotReady)
	}
	share := q.Limit
	if share > 0 {
		share = max(1, share/len(indexers))
	}
	var asking sync.WaitGroup
	for _, row := range indexers {
		asking.Go(func() {
			defer contain(out, row.ID)
			if err := n.byWords(ctx, out, row, words, share); err != nil {
				out.Failed(row.ID, err)
			}
		})
	}
	asking.Wait()
	return ctx.Err()
}

// Check asks every row for a sign of life, all at once.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	trackers, indexers, routers := n.rows(trackerKind.Kind), n.rows(indexerKind.Kind), n.rows(routerKind.Kind)
	if len(trackers)+len(indexers)+len(routers) == 0 {
		return errNoRow
	}
	var asking sync.WaitGroup
	if len(routers) > 0 {
		asking.Go(func() {
			defer contain(out, dhtSource)
			n.checkRouters(ctx, out, routers)
		})
	}
	each := func(rows []sdk.Source, check func(context.Context, sdk.Sink, sdk.Source) error) {
		for _, row := range rows {
			asking.Go(func() {
				defer contain(out, row.ID)
				if err := check(ctx, out, row); err != nil {
					out.Failed(row.ID, err)
				}
			})
		}
	}
	each(trackers, n.checkTracker)
	each(indexers, n.checkIndexer)
	asking.Wait()
	return ctx.Err()
}

// contain turns a fault while one row is asked into that row's failure. The core guards
// the goroutine it calls a plugin on, but not the ones a plugin starts, where a panic
// would take strata down with it.
func contain(out sdk.Sink, source string) {
	if fault := recover(); fault != nil {
		out.Failed(source, fmt.Errorf("the BitTorrent plugin broke while asking (%v): a fault in the plugin, not in what was asked", fault))
	}
}

// memo is what a copy of a tracker or an indexer remembers: the server that showed it. A
// copy of the DHT has no memo: it is the same copy whichever router strata got in by. A locator names a torrent and
// no server, and a row keeps its id when the user gives it another address: a copy whose
// memo names another server than the row has now is left alone.
type memo struct {
	V  int    `json:"v"`
	At string `json:"at"` // host, and port if the address has one, in lower case
}

func memoOf(host string) string {
	text, _ := json.Marshal(memo{V: 1, At: host})
	return string(text)
}

// shownAt reports whether a known copy was shown by the server a row has now. A memo comes
// back from outside like any answer: one that cannot be read names no server.
func shownAt(known *sdk.Sighting, host string) bool {
	var m memo
	return json.Unmarshal([]byte(known.Memo), &m) == nil && m.V == 1 && m.At == host
}

// name is what people call a row.
func name(row sdk.Source) string {
	if row.Name != "" {
		return row.Name
	}
	return row.ID
}

// enumerate writes a list as people do: "a", "a and b", "a, b and c".
func enumerate(parts []string) string {
	if len(parts) < 2 {
		return strings.Join(parts, "")
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
