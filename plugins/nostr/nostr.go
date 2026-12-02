// Package nostr is the strata network for Nostr relays, asked for file-metadata events.
//
// A relay keeps signed JSON events and hands them out over WebSocket (NIP-01). An event of
// kind 1063 (NIP-94) is somebody's statement that a file with a SHA-256, a size and a type
// is at a web address. The plugin asks every relay the user switched on for such events, by
// the file's SHA-256 or by words, and reports each address an event names as a copy that a
// stranger asserts: the address is never contacted.
//
// This file holds the manifest and the fan-out. relay.go knows a row's address and what a
// relay is asked about a file; websocket.go speaks RFC 6455; ask.go holds the conversation;
// event.go reads an event; info.go reads what a relay says about itself; pause.go keeps
// the rest a relay asked for.
package nostr

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the Nostr network.
var Plugin = sdk.Plugin{Manifest: manifest(), Open: open}

const (
	// relayKind is the one kind of source row: a relay.
	relayKind = "relay"
	// addressField holds the address of a relay row.
	addressField = "url"
	// scheme is the name a file-metadata event knows a file by, and the only one a relay
	// can be asked by.
	scheme = "sha256"
)

// born is the start of 2020, the year the Nostr protocol appeared. No event is older.
var born = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

func manifest() sdk.Manifest {
	return sdk.Manifest{
		Contract: 1,
		ID:       "nostr",
		Version:  "0.1.0",
		Name:     "Nostr",
		Born:     born.Year(),
		Summary: "Relays of the social network Nostr hand out signed notes, among them notes that say at which " +
			"web address a file with a certain SHA-256 can be found; strata asks the relays you switch on for those.",
		Exposure: "Every relay that is switched on sees your internet address and the SHA-256 or the words you ask " +
			"for; the addresses the notes name are never contacted, and the file's name and content are never sent.",
		Search: true,
		Locate: []string{scheme},
		Sources: []sdk.SourceKind{{
			Kind: relayKind,
			Name: "Relay",
			Summary: "A server that keeps Nostr's notes. None is built in: add the relays you choose, your own " +
				"included. A relay that is on is also asked in the background, when " +
				"strata checks your files again.",
			Fields: []sdk.Field{{
				Key: addressField, Label: "Address", Kind: sdk.Text, Required: true,
				Help: "The relay's address, like wss://relay.example.org; start it with ws:// only for a relay without encryption.",
			}},
			// No relay ships: which one strata asks is the user's to choose and enter.
		}},
		NeedsSource: true,
		// Only the relays the user sees in the settings. The addresses that events name
		// are read and never contacted.
		Reach: []string{"setting:" + relayKind + "." + addressField},
		// One survey costs each relay one connection with one subscription, which is what a
		// relay is there for; no relay ships, so no limit on connections is known in
		// advance. Unattended, because the relays asked are those the user added, and the
		// row's summary says they are asked in the background too.
		Pace: sdk.Pace{PerHour: 60, Unattended: true},
	}
}

// network is Nostr, switched on. It holds no connection: each is opened and closed inside
// the call that needs it.
type network struct {
	sdk.Unsupported // no hand-off: a locator is a web address a browser opens
	host            sdk.Host
}

func open(h sdk.Host) (sdk.Network, error) {
	return &network{host: h}, nil
}

// sideBySide is how many relays are asked at the same time.
const sideBySide = 8

// Locate asks every switched-on relay for the file-metadata events that carry the SHA-256
// of f, and reports each address they name.
//
// A relay is asked by the file's SHA-256, or without one by the name its row reported a
// copy under before. A copy belongs to the row that reported it at the address the row has
// now: copies of a row that is switched off, gone or moved are left alone, because the relay
// that showed them is not among those strata may ask.
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rows := n.host.Settings().Of(relayKind)
	if len(rows) == 0 {
		return fmt.Errorf("%w: no relay is switched on", sdk.ErrNotReady)
	}
	relays := n.relays(rows, out)
	plan, left := questions(relays, f)
	if left > 0 {
		sdk.Tracef(out, "%d known %s not re-checked: the relay that showed %s is switched off, gone, or has a new address.",
			left, plural(left, "copy is", "copies are"), plural(left, "it", "them"))
	}
	if len(relays) > 0 && len(plan) == 0 {
		return fmt.Errorf("%w: a relay is asked by a file's SHA-256, and was given none", sdk.ErrUnsupported)
	}
	each(plan, out, func(q question) { n.locate(ctx, out, q, f.Limit) })
	return ctx.Err()
}

// locate puts the question of one relay and reports its answer.
//
// What absence means: a relay looks through its store before it sends EOSE (NIP-01: "After
// the initial queries for all filters are complete, the relay MUST send EOSE"), so an EOSE
// to strata's own subscription without one event is that relay's "no". A known copy is
// gone when the relay's answer was whole and no event names its address any more.
func (n *network) locate(ctx context.Context, out sdk.Sink, q question, limit int) {
	if ctx.Err() != nil {
		return // cut short: the relay stays unasked, which is not its failure
	}
	row := q.relay.row.ID
	a, err := n.ask(ctx, out, q.relay, filter{Kinds: []int{fileMetadata}, X: []string{q.hash}, Limit: locateLimit}, q.hash)
	found := sightings(q.relay, a.events, 0)
	// A known copy is answered whatever the core's limit: first those, then as many new
	// ones as the limit leaves room for.
	reported := 0
	for _, wanted := range []bool{true, false} {
		for _, s := range found {
			if slices.Contains(q.known, s.Locator) == wanted && (wanted || limit == 0 || reported < limit) {
				out.Found(s)
				reported++
			}
		}
	}
	switch {
	case ctx.Err() != nil:
		return // given up: the relay is not to blame
	case err != nil:
		out.Failed(row, err)
		return
	case a.withheld && len(found) == 0:
		out.Failed(row, fmt.Errorf("%s says it may show more to someone who logs in, and strata does not log in", q.relay.host))
		return
	case a.empty():
		out.Nothing(row)
	}
	if !a.whole() {
		return
	}
	named := map[string]bool{}
	for _, s := range found {
		named[s.Locator] = true
	}
	for _, locator := range q.known {
		if !named[locator] {
			out.Gone(row, locator)
		}
	}
	if len(found) == 0 && !a.empty() && len(q.known) == 0 {
		// A whole answer of events that fit the question and name nothing strata
		// reports: the relay was asked, showed no copy, and that is no "no".
		sdk.Unsure(out, row)
	}
}

// Search asks by words every switched-on relay that says it can search (NIP-50). A relay
// that does not say so is not asked: it would ignore the words and hand out whatever file
// events it has. No hit by words proves nothing, so nothing is ever reported as absent.
func (n *network) Search(ctx context.Context, q sdk.Query, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rows := n.host.Settings().Of(relayKind)
	if len(rows) == 0 {
		return fmt.Errorf("%w: no relay is switched on", sdk.ErrNotReady)
	}
	words := wordsOf(q.Text)
	if words == "" {
		return fmt.Errorf("%w: there are no words to ask for", sdk.ErrUnsupported)
	}
	limit := searchLimit
	if q.Limit > 0 && q.Limit < limit {
		limit = q.Limit
	}
	var plan []question
	for _, r := range n.relays(rows, out) {
		plan = append(plan, question{relay: r})
	}
	each(plan, out, func(q question) { n.search(ctx, out, q.relay, words, limit) })
	return ctx.Err()
}

// search asks one relay by words, if it says it can be.
func (n *network) search(ctx context.Context, out sdk.Sink, r relay, words string, limit int) {
	if ctx.Err() != nil {
		return
	}
	about, err := n.information(ctx, out, r)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		out.Failed(r.row.ID, err)
		return
	}
	if !about.searches {
		return // traced by information: not a failure of the relay, it was never asked
	}
	a, err := n.ask(ctx, out, r, filter{Kinds: []int{fileMetadata}, Search: words, Limit: limit}, "")
	for _, s := range sightings(r, a.events, limit) {
		out.Found(s)
	}
	if err != nil && ctx.Err() == nil {
		out.Failed(r.row.ID, err)
	}
}

// Check shakes hands with every switched-on relay and leaves, and says whether each relay
// publishes that it can be asked by words.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rows := n.host.Settings().Of(relayKind)
	if len(rows) == 0 {
		return fmt.Errorf("%w: no relay is switched on; switch one on or add your own", sdk.ErrNotReady)
	}
	var plan []question
	for _, r := range n.relays(rows, out) {
		plan = append(plan, question{relay: r})
	}
	each(plan, out, func(q question) {
		if ctx.Err() != nil {
			return
		}
		if err := n.check(ctx, out, q.relay); err != nil && ctx.Err() == nil {
			out.Failed(q.relay.row.ID, err)
		}
	})
	return ctx.Err()
}

// check opens a WebSocket connection to one relay and closes it again. What the relay
// says about itself is read afterwards and fails nobody: a relay need not publish it.
func (n *network) check(ctx context.Context, out sdk.Sink, r relay) error {
	s, err := n.connect(ctx, out, r)
	if err != nil {
		return err
	}
	s.leave(nil)
	if _, err := n.information(ctx, out, r); err != nil {
		sdk.Tracef(out, "%s did not show what it says about itself (%v): strata then does not ask it by words.", r.host, err)
	}
	return nil
}

// relays returns the rows whose address can be asked, and reports the others as failed.
func (n *network) relays(rows []sdk.Source, out sdk.Sink) []relay {
	var usable []relay
	for _, row := range rows {
		r, err := newRelay(row)
		if err != nil {
			out.Failed(row.ID, fmt.Errorf("%w: %v", sdk.ErrNotReady, err))
			continue
		}
		usable = append(usable, r)
	}
	return usable
}

// each runs do for every relay of the plan, a few at a time, and waits for all of them.
func each(plan []question, out sdk.Sink, do func(question)) {
	var asking sync.WaitGroup
	side := make(chan struct{}, sideBySide)
	for _, q := range plan {
		asking.Go(func() {
			defer contain(out, q.relay.row.ID)
			side <- struct{}{}
			defer func() { <-side }()
			do(q)
		})
	}
	asking.Wait()
}

// contain turns a fault while one relay is asked into that relay's failure. The core
// guards the goroutine it calls a plugin on, but not the ones a plugin starts, where a
// panic would take strata down with it.
func contain(out sdk.Sink, source string) {
	if fault := recover(); fault != nil {
		out.Failed(source, fmt.Errorf("the nostr plugin broke while asking (%v): a fault in the plugin, not in what was asked", fault))
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
