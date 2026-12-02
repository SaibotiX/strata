// Package gemini is the strata network for Gemini, the small-web protocol of 2019.
//
// A Gemini server holds pages and files under gemini: addresses. The protocol has no
// search, no hash, no size and no date, so strata does two things there. It asks the
// holder of an address whether something is there: for the gemini: links the user gave
// for a file and for the copies it knows. And it asks search capsules, the search engines
// of that network, by words or for a file's name; they are the source rows.
//
// This file holds the manifest and puts a question to every row and every address;
// address.go reads rows, links and results and writes an address in its one spelling;
// exchange.go holds one conversation, with the certificate, the bounds and the redirects;
// reply.go reads a status line; capsule.go asks a capsule and reads its page of results;
// link.go asks the holder of one address; quiet.go keeps a server's wish to be left alone.
package gemini

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the Gemini network.
var Plugin = sdk.Plugin{Manifest: manifest(), Open: open}

const (
	// capsuleKind is the one kind of source row: a search capsule.
	capsuleKind = "capsule"
	// addressField is the one field of such a row.
	addressField = "address"
)

func manifest() sdk.Manifest {
	return sdk.Manifest{
		Contract: sdk.Contract,
		ID:       "gemini",
		Version:  "0.1.0",
		Name:     "Gemini",
		Born:     2019,
		Summary: "Pages and files on small servers that speak Gemini, a quiet network beside the web: strata checks " +
			"the gemini: links you give for a file, and asks the network's search engines by words or for the file's name.",
		Exposure: "A search capsule you switch on sees your internet address and the words or the file's name you ask for. " +
			"strata also contacts the server of each gemini: link you give, and the servers of up to eight files that a " +
			"capsule lists under your file's name, to ask whether the file is there: each sees your internet address and " +
			"which of its addresses was asked about, and so does a server it sends strata on to. Nobody else is told anything.",
		Search: true,
		// Gemini names no bytes: no hash, no size. A file can only be asked for by its name.
		Locate: []string{sdk.Label},
		Leads:  []string{"gemini"},
		Sources: []sdk.SourceKind{{
			Kind: capsuleKind,
			Name: "Search capsule",
			Summary: "A search engine of the Gemini network. None is built in: add the capsules you choose, by their " +
				"names. A capsule that is on is asked when you search by words, and for a file's name " +
				"when you have that file checked: never in the background.",
			Fields: []sdk.Field{{Key: addressField, Label: "Address", Kind: sdk.Text, Required: true,
				Help: "The capsule's name, like search.example.org; strata asks its search at /search."}},
			// No capsule ships: which one strata asks is the user's to choose and enter.
		}},
		// A capsule's host on any port, because the user typed it; for a link, and for what a
		// capsule lists, any public host, but on Gemini's own port alone: such an address is
		// text from anywhere. One on another port is asked only at the host of a row.
		Reach: []string{"setting:" + capsuleKind + "." + addressField, "public:" + fmt.Sprint(defaultPort)},
		// Never asked while the user is away: search capsules commonly close /search to "*"
		// in their robots.txt, and Gemini's rules for robots ask every automated client to
		// keep to that. A search the user
		// starts is a person's request, as from a browser; one in the background is a bot's.
		// The contract has one switch for a network, so the links wait with the capsules.
		Pace: sdk.Pace{Unattended: false},
	}
}

// network is Gemini, switched on. It holds nothing between calls: every conversation is
// opened, held and ended inside one of them, and what lasts (a server's certificate, its
// wish to be left alone) is kept through the host.
type network struct {
	sdk.Unsupported // no hand-off: a gemini: locator is the address a Gemini browser opens
	host            sdk.Host
}

func open(h sdk.Host) (sdk.Network, error) { return &network{host: h}, nil }

const (
	// sideBySide is how many servers are asked at the same time; the addresses at one
	// server are asked one after another, since such servers are small.
	sideBySide = 8
	// maxMatches is how many results of a file's name one capsule may have asked about at
	// their holders: each costs a third party a connection.
	maxMatches = 8
)

// Search asks every capsule that is on for the words, and reports the first page of each
// answer. A result is what the capsule's index says: nobody else is asked.
func (n *network) Search(ctx context.Context, q sdk.Query, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	words := oneLine(q.Text)
	if words == "" {
		return errors.New("there are no words to search for")
	}
	capsules, refused := n.capsules(out)
	if len(capsules) == 0 && !refused {
		return fmt.Errorf("%w: no search capsule is switched on", sdk.ErrNotReady)
	}
	c := n.begin(ctx, out, capsules)
	// Each capsule has the same share of what the question may show: one that answers later
	// does not find the room used up, and the same words show the same results whichever
	// capsule was the faster.
	most := 0
	if q.Limit > 0 {
		most = max(q.Limit/len(capsules), 1)
	}
	c.each(capsules, func(_ int, row capsule) error {
		found, err := c.search(row, words)
		if err != nil {
			return err
		}
		if most > 0 && len(found) > most {
			sdk.Tracef(out, "%s: the first %d of these results are shown, which is this capsule's share of what one question shows.", row.t.name(), most)
			found = found[:most]
		}
		for _, r := range found {
			out.Found(r.sighting(row.row))
		}
		if len(found) == 0 {
			sdk.Unsure(out, row.row.ID) // an index without a hit proves nothing
		}
		return nil
	})
	return ctx.Err()
}

// Locate asks the holder of every link and every known copy in f.Known whether it is
// there, and asks every capsule that is on for a file of f's name.
//
// A link is reported under its own text. A copy a capsule listed keeps the row it came
// from, and is asked about at its own holder, never at the capsule: so it is asked about
// whatever became of the row. What a capsule lists under the file's name is an index's
// memory, so its holder is asked before it is reported: a result whose holder says no, or
// cannot be asked, is no copy.
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	capsules, refused := n.capsules(out)
	c := n.begin(ctx, out, capsules)
	var asked []question
	seen := map[[2]string]bool{}
	for _, k := range f.Known {
		if id := [2]string{k.Source, k.Locator}; seen[id] {
			continue
		} else {
			seen[id] = true
		}
		at, err := readAddress(k.Locator)
		if err != nil {
			out.Failed("", fmt.Errorf("%s %v", describe(k), err))
			refused = true
			continue
		}
		asked = append(asked, question{known: k, at: at})
	}
	name := oneLine(f.Label)
	switch {
	case len(capsules) == 0:
	case f.Label == "":
		out.Trace("The file's name is kept private, so no search capsule is asked for it.")
	case name == "":
		out.Trace("The file's name holds nothing a search could be asked for: no search capsule is asked for it.")
	}
	byName := name != "" && len(capsules) > 0
	if len(asked) == 0 && !byName && !refused {
		if len(capsules) == 0 {
			return fmt.Errorf("%w: no search capsule is switched on, and the file has no gemini: link to check", sdk.ErrNotReady)
		}
		return fmt.Errorf("%w: Gemini is asked by a file's name or through its gemini: links, and strata was given neither", sdk.ErrUnsupported)
	}
	var asking sync.WaitGroup
	asking.Go(func() {
		defer contain(out, "", "")
		c.recheck(asked)
	})
	searched := make([]bool, len(capsules)) // the capsules that answered the search
	if byName {
		asking.Go(func() {
			defer contain(out, "", "")
			c.each(capsules, func(i int, row capsule) error {
				found, err := c.search(row, name)
				if err != nil {
					return err
				}
				searched[i] = true
				c.confirm(row, found, f.Label, seen, f.Limit)
				return nil
			})
		})
	}
	asking.Wait()
	for i, row := range capsules {
		// A capsule that listed no copy of that name, or none its holder confirmed, proves
		// nothing; one of whose copies a holder spoke said enough.
		if searched[i] && !c.spoke(row.row.ID) {
			sdk.Unsure(out, row.row.ID)
		}
	}
	return ctx.Err()
}

// Check asks every capsule that is on for its search without words, which a search
// capsule answers with one line, its prompt ("10 Search for something"): nothing is
// searched for and no page is sent. Links are not checked here: each is asked when its
// file is.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	capsules, refused := n.capsules(out)
	if len(capsules) == 0 && !refused {
		out.Trace("No search capsule is switched on, so there is nothing to test. Links you give for a file are " +
			"checked as they are given, at their own servers.")
		return nil
	}
	c := n.begin(ctx, out, capsules)
	c.each(capsules, func(_ int, row capsule) error {
		r, _, from, err := c.ask(promptAt(row.t), false)
		switch {
		case err != nil:
			return err
		case r.kind() == 1 || r.kind() == 2:
			return nil // it asks for words, or shows a page to enter them on
		case r.status == statusNotFound:
			return fmt.Errorf("%w: %s has no search at %s (%s); is it a search capsule?", sdk.ErrNotReady, from.t.name(), searchPath, r.said())
		}
		return fmt.Errorf("%s %s", from.t.name(), r.refusal())
	})
	return ctx.Err()
}

// capsules returns the rows whose address can be asked, and reports the others as failed.
// A capsule that two rows name is asked once, through the first of them: asked twice at
// the same moment, a small server would be told the same thing twice for one answer.
func (n *network) capsules(out sdk.Sink) (usable []capsule, refused bool) {
	first := map[target]sdk.Source{}
	for _, row := range n.host.Settings().Of(capsuleKind) {
		t, err := readCapsule(row)
		if other, twice := first[t]; err == nil && twice {
			err = fmt.Errorf("the capsule %s is asked through the row %q already: one of the two rows is enough", t.name(), clean(rowName(other), 80))
		}
		if err != nil {
			out.Failed(row.ID, fmt.Errorf("%w: %v", sdk.ErrNotReady, err))
			refused = true
			continue
		}
		first[t] = row
		usable = append(usable, capsule{row: row, t: t})
	}
	return usable, refused
}

// rowName is what people call a row.
func rowName(row sdk.Source) string {
	if row.Name != "" {
		return row.Name
	}
	return row.ID
}

// each runs do for every capsule, a few side by side, and waits for all. A capsule that
// cannot be asked fails alone.
func (c *call) each(capsules []capsule, do func(i int, row capsule) error) {
	var asking sync.WaitGroup
	side := make(chan struct{}, sideBySide)
	for i, row := range capsules {
		asking.Go(func() {
			defer contain(c.out, row.row.ID, "")
			side <- struct{}{}
			defer func() { <-side }()
			if err := do(i, row); err != nil {
				c.out.Failed(row.row.ID, err)
			}
		})
	}
	asking.Wait()
}

// question is one known copy or link, and the address it is asked at.
type question struct {
	known sdk.Sighting
	at    address
}

// describe names what a failure is about: a link by itself, a copy by its address.
func describe(k sdk.Sighting) string {
	if k.Source == "" {
		return "the link " + shownLink(k.Locator)
	}
	return "the copy at " + shownLink(k.Locator)
}

// recheck asks the holder of every known copy and link, and reports each under the row
// and the text it is known by. Servers are asked side by side, a few at a time; the
// addresses at one server one after another.
func (c *call) recheck(asked []question) {
	var servers []string
	at := map[string][]question{}
	for _, q := range asked {
		if _, listed := at[q.at.t.addr()]; !listed {
			servers = append(servers, q.at.t.addr())
		}
		at[q.at.t.addr()] = append(at[q.at.t.addr()], q)
	}
	var asking sync.WaitGroup
	side := make(chan struct{}, sideBySide)
	for _, server := range servers {
		asking.Go(func() {
			defer contain(c.out, "", "")
			side <- struct{}{}
			defer func() { <-side }()
			for _, q := range at[server] {
				func() {
					defer contain(c.out, "", describe(q.known))
					c.report(q, c.look(q.at))
				}()
			}
		})
	}
	asking.Wait()
}

// report says what the holder of a known copy or a link answered.
func (c *call) report(q question, v verdict) {
	k := q.known
	switch v.state {
	case there:
		found := sdk.Sighting{Source: k.Source, Locator: k.Locator, Title: k.Title, Size: k.Size, SizeApprox: k.SizeApprox, Holder: v.holder}
		if found.Title == "" {
			found.Title = clean(q.at.file(), 200)
		}
		c.speak(k.Source)
		c.out.Found(found)
	case gone:
		c.speak(k.Source)
		c.out.Gone(k.Source, k.Locator)
	default:
		// The failure is the holder's, not the row's that once listed the copy: it has no
		// source, and its words say which address.
		c.out.Failed("", fmt.Errorf("%s: %w", describe(k), v.err))
	}
}

// confirm asks the holders of what a capsule lists under the file's name, and reports
// those that are there. A result counts only if the last name of its path is the file's
// name. One that is known already is left to recheck, which reports it under the same row.
func (c *call) confirm(row capsule, found []result, label string, known map[[2]string]bool, limit int) {
	most := maxMatches
	if limit > 0 && limit < most {
		most = limit
	}
	matches, more := 0, 0
	for _, r := range found {
		if r.at.file() != label || known[[2]string{row.row.ID, r.at.String()}] {
			continue
		}
		if matches == most {
			more++
			continue
		}
		matches++
		switch v := c.look(r.at); v.state {
		case there:
			s := r.sighting(row.row)
			s.Holder = v.holder
			c.speak(row.row.ID)
			c.out.Found(s)
		case gone:
			sdk.Tracef(c.out, "%s lists %s, and its holder says that nothing is there: it is no copy.", row.t.name(), r.at.shown())
		default:
			sdk.Tracef(c.out, "%s lists %s, and its holder could not be asked (%v): it is not reported as a copy.", row.t.name(), r.at.shown(), v.err)
		}
	}
	if more > 0 {
		sdk.Tracef(c.out, "%s lists %d more of that name; strata asks the holders of %d at most.", row.t.name(), more, most)
	}
}

// speak notes that a holder answered about a copy of a row, and spoke says whether one did.
func (c *call) speak(source string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.spoken[source] = true
}

func (c *call) spoke(source string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.spoken[source]
}

// contain turns a fault while one server is asked into a failure of what was asked of it:
// a row, or a link or copy named in about. The core guards the goroutine it calls a plugin
// on, but not the ones a plugin starts, where a panic would take strata down with it.
func contain(out sdk.Sink, source, about string) {
	if fault := recover(); fault != nil {
		if about != "" {
			about += ": "
		}
		out.Failed(source, fmt.Errorf("%sthe gemini plugin broke while asking (%v): a fault in the plugin, not in what was asked", about, fault))
	}
}

// oneLine makes words safe to send and to compare: a request is one line, so every
// control character becomes a blank, and runs of blanks one space.
func oneLine(words string) string {
	words = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(words, " "))
	return strings.Join(strings.Fields(words), " ")
}
