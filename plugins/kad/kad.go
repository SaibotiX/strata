// Package kad is the strata network for Kad, the table of nodes of eMule and aMule.
//
// In Kad the programs of the eDonkey2000 world find files and their holders without a
// server. Every node has an id of 128 bits; whoever shares a file publishes itself as a
// source under the file's eD2k hash, and the file under each word of its name, at the
// nodes whose ids are nearest; whoever asks walks toward those nodes and asks them.
// strata only asks: by single packets (UDP), with the four requests a node answers to
// anybody, none of which carries an id of the asker. It publishes nothing, says no hello,
// enters no node's table and answers nobody.
//
// This file holds the manifest and what each kind of question makes of the nodes'
// answers. walk.go is the question itself: getting in, the lookup, the search. wire.go
// knows the packets, nodesdat.go the list of nodes that web sites offer, words.go how
// words become a key, rows.go the ways in, kept.go what lasts between calls.
package kad

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the Kad network.
var Plugin = sdk.Plugin{Manifest: manifest(), Open: open}

const (
	// scheme is the name Kad knows a file by, and the only one it can be asked by.
	scheme = "ed2k"
	// source is the word every copy is reported under: Kad as a whole says so, whichever
	// row strata got in by. It never changes.
	source = "kad"
)

func manifest() sdk.Manifest {
	return sdk.Manifest{
		Contract: sdk.Contract,
		ID:       "kad",
		Version:  "0.1.0",
		Name:     "Kad",
		// eMule's first release with Kad is 0.42a of 2004.
		Born: 2004,
		Summary: "The table of nodes of eMule and aMule, the programs of the eDonkey2000 world: they find files and " +
			"their holders in it without a server, each asking the nodes whose ids are nearest the eD2k hash of a " +
			"file, or the hash of a word of its name.",
		Exposure: "Each node a question asks, some ten to twenty computers of strangers, sees your internet address, " +
			"and those nearest also what you ask for, unencrypted: the eD2k hash and the size of a file, or the hash " +
			"of one word with the other words beside it. The web server of a list sees your address when the " +
			"list is fetched. Once a way in is switched on, strata asks about the files of your library in the " +
			"background too, up to five an hour. strata publishes nothing, enters no node's table and answers " +
			"nobody. A node allows one internet address only so many questions a minute and bans an address that " +
			"asks far more, for two hours: strata and an eMule or aMule at your address share what a node allows.",
		Search: true,
		// By the hash alone, not by the file's name: a search by a word
		// of the name is not worth telling strangers the name.
		Locate: []string{scheme},
		Sources: []sdk.SourceKind{{
			Kind: listKind,
			Name: "List of nodes",
			Summary: "The web address of a nodes.dat, the list of nodes that sites of the eMule world offer to " +
				"newcomers. strata fetches it when it keeps no node that answers, once a day at most, and asks " +
				"the nodes in it. A list that is switched on is used in the background too, when strata checks " +
				"your files again. None is built in: add the list you choose. Whose nodes a list names is " +
				"yours to judge.",
			Fields: []sdk.Field{{
				Key: urlField, Label: "Web address", Kind: sdk.Text, Required: true,
				Help: "The address of a nodes.dat file, like https://example.org/nodes.dat.",
			}},
			// No list ships: which one strata fetches is the user's to choose and enter.
		}, {
			Kind: nodeKind,
			Name: "Node",
			Summary: "One node of Kad that you know, such as your own eMule or aMule. strata asks it for nodes to " +
				"start from when it keeps none that answers, also in the background, when it checks your files " +
				"again.",
			Fields: []sdk.Field{{
				Key: addressField, Label: "Address", Kind: sdk.Text, Required: true,
				Help: "The node's address and its UDP port for Kad, like 203.0.113.5:4672 or node.example:4672.",
			}},
		}},
		// Without a way in nobody can be asked, and none ships: the user adds one.
		NeedsSource: true,
		// The web server of a list, the node of a row, and the nodes those name: a node is
		// at any address and any port, and is written to by single packets alone.
		Reach: []string{"setting:" + listKind + "." + urlField, "udp:setting:" + nodeKind + "." + addressField, "udp:public"},
		// Every copy is reported under one word, whichever row was the way in.
		SourceWords: map[string]string{source: "Kad's nodes"},
		// Asked while nobody watches too, five files an hour at most: what one aMule does by
		// itself. It looks for the sources of each file it downloads in Kad with nobody
		// there, five files at a time and each again after an hour at the earliest, by the
		// lookup and the search this plugin sends and a hello besides.
		Pace: sdk.Pace{Unattended: true, PerHour: 5},
		// No patience of its own: a question is bounded at 40 seconds (walk.go), beside the
		// time strata needs to read the file.
	}
}

// network is Kad, switched on. It holds no socket and nothing learned: every question
// begins and ends inside one call, and what lasts lies in the host's store.
type network struct {
	sdk.Unsupported // no hand-off: a locator is the link every eD2k program opens
	host            sdk.Host
	// keeping has the calls of one run take turns at the table they keep (kept.go).
	keeping sync.Mutex
}

func open(h sdk.Host) (sdk.Network, error) { return &network{host: h}, nil }

// Search asks Kad by words. The key is the hash of one word (words.go says which); the
// nodes that index it are asked for the files published under it whose names hold the
// other words too. An entry is a file as its publishers described it: hash, name and size. Each file
// is reported once.
func (n *network) Search(ctx context.Context, q sdk.Query, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	word, others, ok := keyword(q.Text)
	if !ok {
		return fmt.Errorf("%w: Kad finds a file by one word of its name, and a word shorter than three letters is none: "+
			"ask with a longer word", sdk.ErrUnsupported)
	}
	target := wordTarget(word)
	s, err := n.begin(ctx, out, target)
	if s == nil {
		return err
	}
	defer s.end()
	ask := fmt.Sprintf("which files were published under the word %s?", strconv.Quote(word))
	if others != "" {
		ask = fmt.Sprintf("which files were published under the word %s, with %s in their names too?", strconv.Quote(word), strconv.Quote(others))
	}
	s.walk(question{target: target, about: "the hash of the word " + strconv.Quote(word), request: keyRequest(target, others), kind: askWords, ask: ask})
	if err := s.failure(); err != nil {
		return err
	}
	s.settle()
	if s.searches == 0 {
		s.unreached()
		return nil
	}

	// One file for each hash and size: the name of the node that knows most publishers
	// of it, and that number.
	type key struct {
		hash id
		size int64
	}
	files := map[key]*entry{}
	nameless, wordless := 0, 0
	for _, e := range s.entries {
		switch {
		case e.name == "" || e.size <= 0:
			nameless++ // an entry without a name is dropped, as aMule drops it
			continue
		case !matches(e.name, word, others):
			wordless++
			continue
		}
		k := key{e.answer, e.size}
		if was := files[k]; was == nil || e.publishers > was.publishers {
			files[k] = &e
		}
	}
	found := make([]*entry, 0, len(files))
	for _, e := range files {
		found = append(found, e)
	}
	slices.SortFunc(found, func(a, b *entry) int {
		return cmp.Or(cmp.Compare(b.publishers, a.publishers), cmp.Compare(a.name, b.name), slices.Compare(a.answer[:], b.answer[:]), cmp.Compare(a.size, b.size))
	})
	reported := len(found)
	if q.Limit > 0 {
		reported = min(reported, q.Limit)
	}
	for _, e := range found[:reported] {
		out.Found(sdk.Sighting{
			Source:  source,
			Locator: locator(e.answer, e.size),
			Title:   e.name,
			Size:    e.size,
			// How many addresses published the file under this word within the last day,
			// by the count of the node that lists it. Not the count of sources an entry
			// carries, which is one publisher's own number.
			Copies: e.publishers,
			Holder: listedBy,
			Names:  []sdk.Name{{Scheme: scheme, Value: e.answer.String()}},
			Proof:  sdk.Asserted,
		})
	}
	said := fmt.Sprintf("%s, %d reported", plural(len(found), "file", "files"), reported)
	if nameless > 0 {
		said += fmt.Sprintf("; %s without a name or a size left out", plural(nameless, "entry", "entries"))
	}
	if wordless > 0 {
		said += fmt.Sprintf("; %s whose name lacks a word that was asked for left out", plural(wordless, "entry", "entries"))
	}
	sdk.Tracef(out, "< %s: %s", s.heard(), said)
	if len(found) == 0 {
		sdk.Unsure(out, source)
	}
	return nil
}

// Locate asks Kad who published itself as a source of a file, by the file's eD2k hash
// and its size. An entry is one program that said so within the last hours, with nothing
// checked but its address. All of them together are one copy: Kad's, with the number of
// those programs. A copy that was known and is not found again is not spoken of: a node
// that holds nothing says nothing, and silence proves nothing.
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	target, size, others, ok := asked(f)
	if !ok {
		return fmt.Errorf("%w: Kad is asked by a file's eD2k hash, and was given none", sdk.ErrUnsupported)
	}
	if others > 0 {
		sdk.Tracef(out, "%s not asked about: Kad is asked about one hash in a question, the file's own.",
			plural(others, "known copy under another hash is", "known copies under other hashes are"))
	}
	s, err := n.begin(ctx, out, target)
	if s == nil {
		return err
	}
	defer s.end()
	ask := fmt.Sprintf("who published itself as a source of the file with this hash and %d bytes?", size)
	if size == 0 {
		ask = "who published itself as a source of the file with this hash?"
	}
	s.walk(question{target: target, about: "the file's hash", request: sourceRequest(target, uint64(size)), kind: askSources, ask: ask})
	if err := s.failure(); err != nil {
		return err
	}
	s.settle()
	if s.searches == 0 {
		s.unreached()
		return nil
	}

	// The distinct programs for each size: one size where the node was told one, since it
	// filters by it; whatever sizes the entries state where the file's is not known.
	sources := map[int64]map[id]bool{}
	otherKind, otherSize, sizeless := 0, 0, 0
	for _, e := range s.entries {
		at := e.size
		switch {
		case !reachable[e.sourceType]:
			otherKind++
			continue
		case size > 0 && e.size > 0 && e.size != size:
			otherSize++
			continue
		case size > 0:
			at = size
		case e.size <= 0:
			sizeless++
			continue
		}
		if sources[at] == nil {
			sources[at] = map[id]bool{}
		}
		sources[at][e.answer] = true
	}
	sizes := make([]int64, 0, len(sources))
	for at := range sources {
		sizes = append(sizes, at)
	}
	slices.SortFunc(sizes, func(a, b int64) int { return cmp.Or(cmp.Compare(len(sources[b]), len(sources[a])), cmp.Compare(a, b)) })
	if f.Limit > 0 {
		sizes = sizes[:min(len(sizes), f.Limit)]
	}
	var said []string
	for _, at := range sizes {
		out.Found(sdk.Sighting{
			Source:  source,
			Locator: locator(target, at),
			Size:    at,
			Copies:  len(sources[at]),
			Holder:  sourcesOf,
			Names:   []sdk.Name{{Scheme: scheme, Value: target.String()}},
			Proof:   sdk.Addressed,
		})
		said = append(said, fmt.Sprintf("%s of the file with %d bytes", plural(len(sources[at]), "source", "sources"), at))
	}
	if len(said) == 0 {
		said = []string{"no source"}
	}
	line := fmt.Sprintf("< %s: %s", s.heard(), strings.Join(said, ", "))
	if otherKind > 0 {
		line += fmt.Sprintf("; %s of a kind no program takes left out", plural(otherKind, "entry", "entries"))
	}
	if otherSize > 0 {
		line += fmt.Sprintf("; %s for a file of another size left out", plural(otherSize, "entry", "entries"))
	}
	if sizeless > 0 {
		line += fmt.Sprintf("; %s without a size left out, since the file's size is not known", plural(sizeless, "entry", "entries"))
	}
	sdk.Tracef(out, "%s", line)
	if len(sizes) == 0 {
		sdk.Unsure(out, source)
	}
	return nil
}

// What the number beside a copy counts, said with every copy (Sighting.Holder): the two
// kinds of question count two different things, over two different times, and both are
// somebody's own word. A source's entry is kept five hours and cleared every half hour at
// most; a publisher of a name is counted for 24 hours, by address, a hundred at most.
const (
	sourcesOf = "Kad: programs that said within the last five and a half hours that they have it"
	listedBy  = "Kad: addresses that published it under this word within a day, by one node's count"
)

// reachable lists the kinds of source an entry can state that aMule takes: 1 and 4 a
// program that can be connected to, 3, 5 and 6 one behind a firewall; 2 is dropped, since
// programs read it differently. An entry without a kind is none: a node stores no source
// without one.
var reachable = map[int]bool{1: true, 3: true, 4: true, 5: true, 6: true}

// asked works out what a question about a file asks by: the file's eD2k hash and its
// size, or, where the file has no such name, the hash and size of the first copy Kad
// reported before. others counts the known copies of this plugin under another hash.
func asked(f sdk.File) (target id, size int64, others int, ok bool) {
	if target, ok = parseID(f.Name(scheme)); ok {
		size = max(f.Size, 0)
	}
	for _, k := range f.Known {
		hash, at, readable := readLocator(k.Locator)
		switch {
		case k.Source != source || !readable:
		case !ok:
			target, size, ok = hash, at, true
		case hash != target:
			others++
		}
	}
	return target, size, others, ok
}

// Check ("Test it") reads every list and asks the node of every row for nodes, and says
// how many nodes strata keeps. A list's nodes are left alone, and so are the nodes kept:
// a node allows one address two bootstrap requests a minute, and ten lookups, and what
// a test used up a question would lack. A node that was asked less than a minute ago is
// not asked again, and the failure says for how much longer.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s, err := n.begin(ctx, out, id{})
	if s == nil {
		return err
	}
	defer s.end()
	if len(s.lists)+len(s.rows) == 0 {
		return fmt.Errorf("%w: no way into Kad is switched on; add the web address of a list of nodes (a nodes.dat), "+
			"or a node you know, or switch one on", sdk.ErrNotReady)
	}
	s.enter(false)
	if err := s.failure(); err != nil {
		return err
	}
	if kept, ok := n.keep(out, s); ok {
		sdk.Tracef(out, "strata now keeps %s of Kad to start from.", plural(kept, "node", "nodes"))
	}
	return nil
}

// failure is the error of a call that could not go on, of one that found nobody to ask
// where no row could have helped, and of one that asked nobody because strata's own pace
// leaves everybody it knows alone: that last one is no failure, and is said as paced.
func (s *session) failure() error {
	switch {
	case s.ctx.Err() != nil:
		return s.ctx.Err()
	case s.broken != nil:
		return s.broken
	case s.searches == 0 && s.rested+s.restedAtSearch > 0 && (s.answers > 0 || s.lookups == 0):
		// The walk ended, or never began, at nodes that another question asked the same
		// within the minute: nothing is known, and nobody was silent.
		return sdk.Paced("%s of Kad that this question would have asked %s asked the same less than a minute ago, and a node allows one "+
			"internet address only so many questions a minute: nothing was asked about; ask again in a minute",
			plural(s.rested+s.restedAtSearch, "node", "nodes"), wasWere(s.rested+s.restedAtSearch))
	case s.answers == 0 && s.lookups > 0 && len(s.lists)+len(s.rows) == 0:
		return fmt.Errorf("%w: none of the %s strata kept of Kad answered, and no row is switched on to get in again by; "+
			"add the web address of a list of nodes (a nodes.dat), or a node you know", sdk.ErrUnreachable, plural(s.lookups, "node", "nodes"))
	}
	return nil
}

// unreached says in the conversation that a walk did not get to where an answer would
// be. That proves nothing and is no failure of anybody's: nothing is reported.
func (s *session) unreached() {
	switch {
	case s.answers == 0 && s.lookups > 0:
		sdk.Tracef(s.out, "No node of Kad answered: nothing was asked about, and nothing is known.")
	case s.lookups == 0:
		sdk.Tracef(s.out, "strata knows no node of Kad that it could ask: nothing was asked.")
	default:
		sdk.Tracef(s.out, "No node near enough to hold an answer was reached: nothing is known.")
	}
}

// heard says for the trace how many of the nodes asked sent an answer.
func (s *session) heard() string {
	said := fmt.Sprintf("%d of them answered", s.said)
	if s.said > 0 {
		said += fmt.Sprintf(", in %s", plural(s.packets, "packet", "packets"))
	}
	if s.cut > 0 {
		said += fmt.Sprintf(" (%d of which could not be read to the end)", s.cut)
	}
	return said
}

// locator is the identity of a copy: the eD2k link of the file, in the form every eD2k
// program opens and plugins/ed2k writes, "ed2k://|file|<name>|<size>|<hash>|/". A file is
// hash and size; the name in a link is free text, and each publisher has its own, so the
// name's place holds the hash again: the link is the same at every survey.
func locator(hash id, size int64) string {
	return "ed2k://|file|" + hash.String() + "|" + strconv.FormatInt(size, 10) + "|" + hash.String() + "|/"
}

// readLocator is the inverse of locator. It refuses every other spelling: a locator is
// compared byte for byte, and one that comes back through the core is a stranger's.
func readLocator(link string) (hash id, size int64, ok bool) {
	rest, ok := strings.CutPrefix(link, "ed2k://|file|")
	if !ok || len(link) > 200 {
		return hash, 0, false
	}
	parts := strings.Split(rest, "|")
	if len(parts) != 4 || parts[3] != "/" || parts[0] != parts[2] {
		return hash, 0, false
	}
	if hash, ok = parseID(parts[0]); !ok {
		return hash, 0, false
	}
	size, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || size < 1 || locator(hash, size) != link {
		return hash, 0, false
	}
	return hash, size, true
}
