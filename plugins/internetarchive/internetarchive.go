// Package internetarchive is the strata network for the Internet Archive, archive.org.
//
// The archive is two things to strata, and each is a source the user can switch off. Its
// items are uploads with files, each file listed with its size and three hashes (items.go).
// Its Wayback Machine keeps captures of web addresses, each with the time of the capture
// and the SHA-1 of what was served (wayback.go). Neither can be asked "who has these
// bytes?" outright: items are found by a file's name, captures by a link the user gave.
// This file holds the manifest and puts one question to both.
package internetarchive

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the Internet Archive.
var Plugin = sdk.Plugin{Manifest: manifest, Open: open}

// The kinds of source. Each is one service without a field of its own: it has the one row
// the manifest ships, which the user can switch off. Kinds and row ids are for good.
const (
	kindItems   = "items"
	kindWayback = "wayback"
)

var manifest = sdk.Manifest{
	Contract: 1,
	ID:       "internetarchive",
	Version:  "0.1.0",
	Name:     "Internet Archive",
	Born:     archiveBorn.Year(),
	Summary: "A public library of the internet, kept since 1996: uploads of software, books, music and " +
		"films with their files, and the Wayback Machine, which keeps dated captures of web addresses.",
	Exposure: "archive.org sees your internet address and what it is asked: the words you search for, a " +
		"file's name if you let names be told, and each link you allow to be passed on, with the file's SHA-1.",
	Search: true,
	// Neither key finds a copy alone: the name finds items whose files are then read, the
	// SHA-1 picks the captures of an address the user gave.
	Locate:      []string{"sha1", sdk.Label},
	Leads:       []string{"http", "https"},
	SharesLeads: true, // the archive is not the host a link names
	NeedsSource: true, // either source will do; with both off there is nobody to ask
	Sources: []sdk.SourceKind{
		{
			Kind:     kindItems,
			Name:     "Archive items",
			Summary:  "What people and libraries uploaded: searched by words, and looked through for a file by its name.",
			Fields:   []sdk.Field{},
			Defaults: []sdk.Source{{ID: "items", Kind: kindItems, Name: "Archive items", Off: true}},
		},
		{
			Kind:     kindWayback,
			Name:     "Wayback Machine",
			Summary:  "Captures of web addresses since 1996: says when it first saw a file's bytes at a link you gave.",
			Fields:   []sdk.Field{},
			Defaults: []sdk.Source{{ID: "wayback", Kind: kindWayback, Name: "Wayback Machine", Off: true}},
		},
	},
	// Search and item records are answered by archive.org itself, the capture index by
	// web.archive.org; none of the calls redirects.
	Reach: []string{itemsHost + ":443", waybackHost + ":443"},
	// The archive states no numbers; it asks programs to add delays and to honour 429.
	// One survey costs at most 1+nameItems requests for items and
	// one for each link, so this is some three requests a minute at the worst.
	Pace: sdk.Pace{PerHour: 30, Unattended: true},
}

// network is the archive, switched on. It holds no connection and no memory between calls:
// every request is the host's.
type network struct {
	sdk.Unsupported // no hand-off: every locator is an address a browser opens
	host            sdk.Host
}

func open(h sdk.Host) (sdk.Network, error) { return &network{host: h}, nil }

// ask returns the row of a kind ready to be asked, if the user has it switched on.
func (n *network) ask(out sdk.Sink, kind, host string) (*ask, bool) {
	rows := n.host.Settings().Of(kind)
	if len(rows) == 0 {
		return nil, false
	}
	return &ask{net: n, out: out, row: rows[0], host: host}, true
}

// Search asks the items by words. The Wayback Machine has no search by words that strata
// could ask.
func (n *network) Search(ctx context.Context, q sdk.Query, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	words := strings.TrimSpace(q.Text)
	if words == "" {
		return errors.New("there are no words to search for")
	}
	items, on := n.ask(out, kindItems, itemsHost)
	if !on {
		return fmt.Errorf("%w: the Internet Archive is searched through its items, and that source is switched off", sdk.ErrNotReady)
	}
	var pause rest
	if err := items.searchItems(ctx, words, atMost(q.Limit)); err != nil {
		pause.failed(out, items.row.ID, err)
	}
	return pause.or(ctx.Err())
}

// Locate looks for a file both ways at once: through the items by its name, and through
// the Wayback Machine by the links the user gave for it. Copies reported in an earlier
// survey are asked about again at the source that reported them; those of a source that is
// switched off are left alone.
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	items, itemsOn := n.ask(out, kindItems, itemsHost)
	wayback, waybackOn := n.ask(out, kindWayback, waybackHost)
	if !itemsOn && !waybackOn {
		return fmt.Errorf("%w: both sources of the Internet Archive are switched off", sdk.ErrNotReady)
	}

	var links, files, captures []sdk.Sighting
	seen := map[[2]string]bool{}
	left := 0
	for _, k := range f.Known {
		id := [2]string{k.Source, k.Locator}
		if seen[id] {
			continue
		}
		seen[id] = true
		switch {
		case k.Source == "":
			links = append(links, k)
		case itemsOn && k.Source == items.row.ID:
			files = append(files, k)
		case waybackOn && k.Source == wayback.row.ID:
			captures = append(captures, k)
		default:
			left++
		}
	}
	if left > 0 {
		sdk.Tracef(out, "%d known %s not re-checked: the source that reported %s is switched off.",
			left, plural(left, "copy is", "copies are"), plural(left, "it", "them"))
	}

	// Each source says in words why it has nothing to ask by, or is given its work.
	var pause rest
	var work []func()
	var idle []string
	label := askable(f.Label)
	sha1 := f.Name("sha1")
	switch {
	case !itemsOn:
		idle = append(idle, itemsOff)
	case label == "" && len(files) == 0:
		idle = append(idle, "its items are found by a file's name, and no name was given to tell")
	default:
		work = append(work, func() {
			defer contain(out, items.row.ID)
			if err := items.locateFiles(ctx, label, atMost(f.Limit), files); err != nil {
				pause.failed(out, items.row.ID, err)
			}
		})
	}
	switch {
	case !waybackOn:
		idle = append(idle, waybackOff)
	case len(links) == 0 && len(captures) == 0:
		idle = append(idle, "the Wayback Machine is asked about links to the file, and no link was given to pass on")
	case !isHex(sha1, 20) && len(captures) == 0:
		idle = append(idle, "the Wayback Machine knows what it captured by SHA-1, and the file's was not given")
	default:
		work = append(work, func() {
			defer contain(out, wayback.row.ID)
			if err := wayback.locateCaptures(ctx, sha1, links, captures); err != nil {
				pause.failed(out, wayback.row.ID, err)
			}
		})
	}
	if len(work) == 0 {
		return fmt.Errorf("%w: the Internet Archive cannot be asked for this file, because %s",
			sdk.ErrUnsupported, strings.Join(idle, ", and "))
	}
	for _, why := range idle {
		if why != itemsOff && why != waybackOff { // the user knows what they switched off
			sdk.Tracef(out, "Not asked: %s.", why)
		}
	}
	var asking sync.WaitGroup
	for _, job := range work {
		asking.Go(job)
	}
	asking.Wait()
	return pause.or(ctx.Err())
}

// rest keeps the pause the archive asked for while its sources were asked. Both hosts are
// the archive's, and the plugin remembers nothing between calls: the answer that says "slow
// down" is reported as its source's failure and is also what the call returns, so that the
// core, which does remember, leaves the whole archive alone for that long.
type rest struct {
	mu  sync.Mutex
	err error
}

// failed reports the failure of one source, and keeps it if it asks for a pause: of two
// pauses the longer.
func (r *rest) failed(out sdk.Sink, source string, err error) {
	out.Failed(source, err)
	if sdk.ReasonOf(err) != sdk.ReasonBusy {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	asked, _ := sdk.RetryAfter(err)
	if kept, _ := sdk.RetryAfter(r.err); r.err == nil || asked > kept {
		r.err = err
	}
}

// or returns the pause that was asked for, or otherwise what the call would return.
func (r *rest) or(otherwise error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	return otherwise
}

// Why a source that is switched off is not asked: said where nothing at all can be asked.
const (
	itemsOff   = "its items are switched off"
	waybackOff = "the Wayback Machine is switched off"
)

// Check asks each switched-on source for a sign of life, one cheap request each.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	items, itemsOn := n.ask(out, kindItems, itemsHost)
	wayback, waybackOn := n.ask(out, kindWayback, waybackHost)
	if !itemsOn && !waybackOn {
		return fmt.Errorf("%w: both sources of the Internet Archive are switched off", sdk.ErrNotReady)
	}
	var asking sync.WaitGroup
	if itemsOn {
		asking.Go(func() {
			defer contain(out, items.row.ID)
			if err := items.checkItems(ctx); err != nil {
				out.Failed(items.row.ID, err)
			}
		})
	}
	if waybackOn {
		asking.Go(func() {
			defer contain(out, wayback.row.ID)
			if err := wayback.checkCaptures(ctx); err != nil {
				out.Failed(wayback.row.ID, err)
			}
		})
	}
	asking.Wait()
	return ctx.Err()
}

// contain turns a fault while one source is asked into that source's failure. The core
// guards the goroutine it calls a plugin on, but not the ones a plugin starts, where a
// panic would take strata down with it.
func contain(out sdk.Sink, source string) {
	if fault := recover(); fault != nil {
		out.Failed(source, fmt.Errorf("the Internet Archive plugin broke while asking (%v): a fault in the plugin, not in what was asked", fault))
	}
}

// atMost turns the core's limit into the number of copies one source reports.
func atMost(limit int) int {
	const usual, most = 20, 50
	if limit <= 0 {
		return usual
	}
	return min(limit, most)
}
