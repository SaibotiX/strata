// Package blossom is the strata network for Blossom, the file servers that grew beside Nostr.
//
// A Blossom server stores blobs under their SHA-256 and answers "HEAD /<sha256>" with whether
// it holds one (BUD-01): the hash is the address. There is no index and no search, so the
// plugin puts that one question to every server the user has switched on, side by side. This
// file holds the manifest and the fan-out; server.go knows a row's address and the identity
// of a copy; ask.go puts the question and reads the answer.
package blossom

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the Blossom network.
var Plugin = sdk.Plugin{Manifest: manifest(), Open: open}

const (
	// serverKind is the one kind of source row: a Blossom server.
	serverKind = "server"
	// addressField holds the address of a server row.
	addressField = "url"
	// scheme is the name Blossom knows a blob by, and the only one it can be asked by.
	scheme = "sha256"
)

// born is the start of the year Blossom appeared: Blossom's specification repository was
// created on 2024-02-20. No copy on a Blossom server is older.
var born = time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

func manifest() sdk.Manifest {
	return sdk.Manifest{
		Contract: 1,
		ID:       "blossom",
		Version:  "0.1.0",
		Name:     "Blossom",
		Born:     born.Year(),
		Summary: "File servers that grew beside the social network Nostr: each stores files under their " +
			"SHA-256 and says, when asked for that name, whether it holds the file.",
		Exposure: "Every server that is switched on sees your internet address and the SHA-256 of the file " +
			"you ask about, whether it holds the file or not; the file's name and content are never sent.",
		Locate: []string{scheme},
		Sources: []sdk.SourceKind{{
			Kind: serverKind,
			Name: "Blossom server",
			Summary: "A server that stores files under their SHA-256. None is built in: add the servers you choose, " +
				"your own included. A server that is on is also asked in the " +
				"background, when strata checks your files again.",
			Required: true,
			Fields: []sdk.Field{{
				Key: addressField, Label: "Address", Kind: sdk.Text, Required: true,
				Help: "The server's address, like blossom.example.org; start it with http:// only for a server without encryption.",
			}},
			// No server ships: which one strata asks is the user's to choose and enter.
		}},
		// Only the servers the user sees in the settings. A server may redirect to a store
		// on another host; that redirect is read as its answer and never followed there.
		Reach: []string{"setting:" + serverKind + "." + addressField},
		// One survey costs each server one request for metadata. No server ships, so no
		// limit is known in advance; a public server may state one in its answers.
		// Unattended, because the servers asked are those the user switched on or added,
		// and the row's summary says they are asked in the background too.
		Pace: sdk.Pace{PerHour: 60, Unattended: true},
	}
}

// network is Blossom, switched on. It holds no connection: every request is the host's.
type network struct {
	sdk.Unsupported // no search (there is no index), no hand-off (a locator opens in a browser)
	host            sdk.Host
}

func open(h sdk.Host) (sdk.Network, error) {
	return &network{host: h}, nil
}

// sideBySide is how many servers are asked at the same time.
const sideBySide = 8

// Locate asks every switched-on server whether it holds the bytes of f.
//
// A server is asked by the file's SHA-256, and by the name in each copy it reported before
// (a re-check can come without the file's names). A copy belongs to the row that reported it
// at the address the row has now: copies of a row that is switched off, gone or moved are
// left alone, because their holder is not among the servers strata may ask.
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rows := n.host.Settings().Of(serverKind)
	if len(rows) == 0 {
		return fmt.Errorf("%w: no Blossom server is switched on", sdk.ErrNotReady)
	}
	servers := n.servers(rows, out)
	plan, left := questions(servers, f)
	if left > 0 {
		sdk.Tracef(out, "%d known %s not re-checked: the server that reported %s is switched off, gone, or has a new address.",
			left, plural(left, "copy is", "copies are"), plural(left, "it", "them"))
	}
	if len(servers) > 0 && len(plan) == 0 {
		return fmt.Errorf("%w: Blossom is asked by a file's SHA-256, and was given none", sdk.ErrUnsupported)
	}
	n.each(plan, out, func(q question) { n.locate(ctx, out, q) })
	return ctx.Err()
}

// locate puts the questions of one server and reports its answers.
func (n *network) locate(ctx context.Context, out sdk.Sink, q question) {
	found := false
	for _, hash := range q.hashes {
		if ctx.Err() != nil {
			return // cut short: the server stays unasked, which is not its failure
		}
		r, err := n.ask(ctx, out, q.server, hash)
		if err != nil {
			out.Failed(q.server.row.ID, err)
			return // it could not be asked: it is not asked about its other copies either
		}
		locator := q.server.locator(hash)
		if !r.holds {
			if q.known[locator] {
				out.Gone(q.server.row.ID, locator)
			}
			continue
		}
		found = true
		out.Found(sdk.Sighting{
			Source:  q.server.row.ID,
			Locator: locator,
			Size:    r.size,
			Born:    r.born,
			Holder:  r.holder,
			Copies:  1,
			Names:   []sdk.Name{{Scheme: scheme, Value: hash}},
			Proof:   sdk.Addressed,
		})
	}
	if !found {
		out.Nothing(q.server.row.ID)
	}
}

// Check asks every switched-on server for a name nobody holds. A Blossom server says no; a
// server that says yes says it to everything and is none.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rows := n.host.Settings().Of(serverKind)
	if len(rows) == 0 {
		return fmt.Errorf("%w: no Blossom server is switched on; switch one on or add your own", sdk.ErrNotReady)
	}
	var plan []question
	for _, s := range n.servers(rows, out) {
		plan = append(plan, question{server: s})
	}
	n.each(plan, out, func(q question) {
		if err := n.check(ctx, out, q.server); err != nil {
			out.Failed(q.server.row.ID, err)
		}
	})
	return ctx.Err()
}

// servers returns the rows whose address can be asked, and reports the others as failed.
func (n *network) servers(rows []sdk.Source, out sdk.Sink) []server {
	var usable []server
	for _, row := range rows {
		s, err := newServer(row)
		if err != nil {
			out.Failed(row.ID, fmt.Errorf("%w: %v", sdk.ErrNotReady, err))
			continue
		}
		usable = append(usable, s)
	}
	return usable
}

// each runs do for every server of the plan, a few at a time, and waits for all of them.
func (n *network) each(plan []question, out sdk.Sink, do func(question)) {
	var asking sync.WaitGroup
	side := make(chan struct{}, sideBySide)
	for _, q := range plan {
		asking.Go(func() {
			defer contain(out, q.server.row.ID)
			side <- struct{}{}
			defer func() { <-side }()
			do(q)
		})
	}
	asking.Wait()
}

// contain turns a fault while one server is asked into that server's failure. The core
// guards the goroutine it calls a plugin on, but not the ones a plugin starts, where a
// panic would take strata down with it.
func contain(out sdk.Sink, source string) {
	if fault := recover(); fault != nil {
		out.Failed(source, fmt.Errorf("the blossom plugin broke while asking (%v): a fault in the plugin, not in what was asked", fault))
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
