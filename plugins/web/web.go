// Package web is the strata network for the web and its CDNs.
//
// The web has no "who has these bytes?" of its own, so the plugin asks three ways. A copy it
// already knows of, or a link the user supplied, is re-checked at its holder with a request
// for metadata only (probe.go, digest.go). Archives and CDNs that know files by hash are
// asked for the hash, and a few open indexes are searched by words: each of them is a kind
// of source row with a file of its own. This file holds the manifest and puts one question
// to all of them at once.
package web

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the web network.
var Plugin = sdk.Plugin{Manifest: manifest(), Open: open}

// kinds lists every kind of source row, in the order the settings show them. A new source
// is one file that defines its kind, and one entry here. The functions of a kind must not
// refer back to this list: Go would refuse the initialisation cycle.
var kinds = []*kind{&softwareHeritage, &jsDelivr, &mediaWiki, &debianSnapshot, &searx}

// kind is one kind of source row: its part of the manifest and the protocol knowledge
// behind it. Each function reports through the ask it is given and returns an error only
// when the row could not be asked.
type kind struct {
	sdk.SourceKind
	// reach lists what rows of this kind contact beyond public addresses.
	reach []string
	// locate asks who has exactly the bytes of f; nil if the kind knows no hashes.
	locate func(ctx context.Context, a *ask, f sdk.File) error
	// search asks by words for at most limit copies; nil if the kind knows no words.
	search func(ctx context.Context, a *ask, words string, limit int) error
	// check makes one cheap request that shows the row can be reached and is set up.
	// Every kind has one.
	check func(ctx context.Context, a *ask) error
}

func manifest() sdk.Manifest {
	m := sdk.Manifest{
		Contract: 1,
		ID:       "web",
		Version:  "0.1.0",
		Name:     "Web",
		Born:     webBorn.Year(),
		Summary: "The web and its CDNs: checks the links a file has, asks archives that know files by " +
			"hash, and searches a few open indexes by words (no large search engine).",
		Exposure: "Every source that is switched on, and the host of every link that is checked, " +
			"sees your internet address and what it is asked: the words, the hash of the file, or the link.",
		Search: true,
		Locate: []string{"sha256", "sha1", "gitblob"},
		Leads:  []string{"http", "https"},
		// A link may point to any host on any port, so does a redirect, and so does the
		// address an index gives for a copy. The host keeps public apart from this
		// computer and its local network.
		Reach: []string{"public"},
		// One survey costs each source one or two requests. Software Heritage allows 120
		// an hour for each address, which leaves room for the user's own questions.
		Pace: sdk.Pace{PerHour: 60, Unattended: true},
	}
	for _, k := range kinds {
		m.Sources = append(m.Sources, k.SourceKind)
		m.Reach = append(m.Reach, k.reach...)
	}
	return m
}

// webBorn is the start of the year the web appeared. No copy on the web is older.
var webBorn = time.Date(1991, 1, 1, 0, 0, 0, 0, time.UTC)

// network is the web, switched on. It holds no connection: every request is the host's.
type network struct {
	sdk.Unsupported // no hand-off: a web locator is the address a browser opens
	host            sdk.Host
}

func open(h sdk.Host) (sdk.Network, error) {
	return &network{host: h}, nil
}

// source is a row that is switched on, with its kind.
type source struct {
	row  sdk.Source
	kind *kind
}

// sources returns the rows the user has switched on, as they are right now.
func (n *network) sources() []source {
	var on []source
	for _, row := range n.host.Settings().Sources {
		for _, k := range kinds {
			if k.Kind == row.Kind {
				on = append(on, source{row, k})
			}
		}
	}
	return on
}

// Search asks every row that can be searched, all at once.
func (n *network) Search(ctx context.Context, q sdk.Query, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	words := strings.TrimSpace(q.Text)
	if words == "" {
		return errors.New("there are no words to search for")
	}
	var asking sync.WaitGroup
	asked := false
	for _, s := range n.sources() {
		if s.kind.search == nil {
			continue
		}
		asked = true
		asking.Go(func() {
			defer contain(out, s.row.ID)
			if err := s.kind.search(ctx, n.ask(out, s.row, nil), words, atMost(q.Limit)); err != nil {
				out.Failed(s.row.ID, err)
			}
		})
	}
	if !asked {
		return fmt.Errorf("%w: no source that can be searched by words is switched on", sdk.ErrNotReady)
	}
	asking.Wait()
	return ctx.Err()
}

// Locate asks every row that knows files by hash, and re-checks every copy in f.Known.
//
// A copy keeps the identity it came with. A link the user supplied has no source: its host
// is asked. A copy that a row reported belongs to that row: the row is asked first, and the
// copy's holder only if the row's answer did not settle it, so that no copy is reported
// twice with different facts. Copies of a row that is switched off are left alone.
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sources := n.sources()
	links, owned := split(f.Known, sources, out)
	var asking sync.WaitGroup
	asked := false
	for _, s := range sources {
		mine := owned[s.row.ID]
		if s.kind.locate == nil && len(mine) == 0 {
			continue
		}
		asked = true
		asking.Go(func() {
			defer contain(out, s.row.ID)
			a := n.ask(out, s.row, mine)
			if s.kind.locate != nil {
				if err := s.kind.locate(ctx, a, f); err != nil {
					out.Failed(s.row.ID, err)
					return // the row could not be asked: its copies are not asked behind its back
				}
			}
			for _, k := range mine {
				if !a.settled[k.Locator] && n.recheck(ctx, out, k) {
					a.settled[k.Locator] = true
				}
			}
			if a.quiet && len(a.settled) == 0 {
				sdk.Unsure(out, s.row.ID)
			}
		})
	}
	// Hosts are asked side by side, but each host for one link at a time.
	side := make(chan struct{}, linkHosts)
	for _, sameHost := range links {
		asked = true
		asking.Go(func() {
			defer contain(out, "")
			side <- struct{}{}
			defer func() { <-side }()
			for _, k := range sameHost {
				n.recheck(ctx, out, k)
			}
		})
	}
	if !asked {
		return fmt.Errorf("%w: no source that knows files by hash is switched on, and the file has no link to check", sdk.ErrNotReady)
	}
	asking.Wait()
	return ctx.Err()
}

// linkHosts is how many hosts are asked about links at the same time.
const linkHosts = 8

// split divides the copies strata knows of by who is asked about them: links by their host,
// and the copies each switched-on row reported by that row's id.
func split(known []sdk.Sighting, sources []source, out sdk.Sink) (links, owned map[string][]sdk.Sighting) {
	on := map[string]bool{}
	for _, s := range sources {
		on[s.row.ID] = true
	}
	links, owned = map[string][]sdk.Sighting{}, map[string][]sdk.Sighting{}
	seen := map[[2]string]bool{}
	left := 0
	for _, k := range known {
		id := [2]string{k.Source, k.Locator}
		if seen[id] {
			continue
		}
		seen[id] = true
		switch {
		case k.Source == "":
			host := ""
			if u, err := webURL(k.Locator); err == nil {
				host = strings.ToLower(u.Hostname())
			}
			links[host] = append(links[host], k)
		case on[k.Source]:
			owned[k.Source] = append(owned[k.Source], k)
		default:
			left++
		}
	}
	if left > 0 {
		sdk.Tracef(out, "%d known %s not re-checked: the source that reported %s is switched off.",
			left, plural(left, "copy is", "copies are"), plural(left, "it", "them"))
	}
	return links, owned
}

// Check asks every row for a sign of life, all at once.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sources := n.sources()
	if len(sources) == 0 {
		out.Trace("No source is switched on. Links you give for a file are still checked at their hosts.")
		return nil
	}
	var asking sync.WaitGroup
	for _, s := range sources {
		asking.Go(func() {
			defer contain(out, s.row.ID)
			if err := s.kind.check(ctx, n.ask(out, s.row, nil)); err != nil {
				out.Failed(s.row.ID, err)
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
		out.Failed(source, fmt.Errorf("the web plugin broke while asking (%v): a fault in the plugin, not in what was asked", fault))
	}
}

// atMost turns the core's limit into the number of copies one row is asked for.
func atMost(limit int) int {
	const usual, most = 20, 50
	if limit <= 0 {
		return usual
	}
	return min(limit, most)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
