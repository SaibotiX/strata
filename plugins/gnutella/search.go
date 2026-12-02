package gnutella

// A question by words: which ultrapeers are visited, what their hits add up to, and the
// copies that come of it.
//
// A copy is a file, known by its SHA-1, never a holder: the programs that answered with
// one SHA-1 are counted by the ids they sign their hit messages with. One program sends
// several messages, and two ultrapeers route the same message twice, so messages are not
// counted. A hit states what its sender says of its own file: the proof is "asserted".

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// sourceSearch is the source of every copy that holders answered a search with, and
	// sourceDHT of every copy the DHT told of: fixed words, for good, and no row. A copy is
	// the same copy whichever row strata got in by.
	sourceSearch = "search"
	sourceDHT    = "dht"

	// sideBySide is how many ultrapeers one question is put to at the same time. Two: an
	// ultrapeer searches dozens of others for its leaf (its "X-Degree" header), so one
	// reaches much of the network; but one alone can be full, or want another kind of
	// leaf, and then the question is not lost. And a second adds holders that the first
	// one does not reach.
	sideBySide = 2
	// maxTries is how many ultrapeers a question connects to at most, those that turn it
	// away among them: three tries, as gtk-gnutella makes, for each of the two.
	maxTries = sideBySide * 3
	// beginBy is how far into a call strata still begins with a new ultrapeer: one begun
	// later would leave less than the time most hits came in.
	beginBy = 10 * time.Second
	// callRoom is how far into a call strata gathers at the latest: the 45 seconds a
	// question has, less what reporting takes.
	callRoom = 40 * time.Second

	// minText and maxText bound the text of a question: ultrapeers drop shorter and longer
	// ones.
	minText = 3
	maxText = 200

	// maxFiles bounds the files one question remembers, and maxPrograms the programs
	// counted for one file; defaultLimit is how many copies are reported where the core
	// names no limit.
	maxFiles     = 2000
	maxPrograms  = 1000
	defaultLimit = 100
	// maxKinds is how many kinds of program a conversation names.
	maxKinds = 6
)

// gathered is what the hits of one question add up to, over all ultrapeers.
type gathered struct {
	mu       sync.Mutex
	files    map[string]*file // by SHA-1 in hex
	messages int              // hit messages read
	results  int              // files they named
	unread   int              // messages that could not be read
	unnamed  int              // results without a SHA-1
	partial  int              // results of a file its program has only a part of
	beyond   int              // results beyond what a question remembers
	programs map[[idSize]byte]bool
	kinds    map[string]int // the programs that answered, by the letters of their kind
}

// file is one SHA-1 and what its holders said of it.
type file struct {
	sha1     string
	arrived  int // the order files were first named in
	names    map[string]int
	sizes    map[int64]int
	tths     map[string]int
	programs map[[idSize]byte]bool
}

func newGathered() *gathered {
	return &gathered{files: map[string]*file{}, programs: map[[idSize]byte]bool{}, kinds: map[string]int{}}
}

// add reads one hit message and counts what it states. It returns the id of the program
// that answered, and false for a message that cannot be read.
func (g *gathered) add(payload []byte) (program [idSize]byte, ok bool) {
	h, err := readHit(payload)
	g.mu.Lock()
	defer g.mu.Unlock()
	if err != nil {
		g.unread++
		return program, false
	}
	g.messages++
	if len(g.programs) < maxPrograms && !g.programs[h.program] {
		g.programs[h.program] = true
		if h.letters != "" {
			g.kinds[h.letters]++
		}
	}
	for _, r := range h.results {
		g.results++
		switch {
		case r.partial:
			g.partial++
			continue
		case r.sha1 == "":
			g.unnamed++
			continue
		}
		f := g.files[r.sha1]
		if f == nil {
			if len(g.files) == maxFiles {
				g.beyond++
				continue
			}
			f = &file{sha1: r.sha1, arrived: len(g.files), names: map[string]int{}, sizes: map[int64]int{},
				tths: map[string]int{}, programs: map[[idSize]byte]bool{}}
			g.files[r.sha1] = f
		}
		if f.programs[h.program] || len(f.programs) == maxPrograms {
			continue // the same program again, by another ultrapeer or in another message
		}
		f.programs[h.program] = true
		f.names[r.name]++
		f.sizes[r.size]++
		if r.tth != "" {
			f.tths[r.tth]++
		}
	}
	return h.program, true
}

// most returns what most holders stated, and the smallest of equals: one answer for the
// same hits in any order.
func most[K cmp.Ordered](stated map[K]int) (best K) {
	top := 0
	for value, times := range stated {
		if times > top || (times == top && value < best) {
			best, top = value, times
		}
	}
	return best
}

// sighting is the copy a file's holders add up to. asked says what the search was for,
// "the search" or "a search for the file's name": the copy says whose word it is.
func (f *file) sighting(asked string) sdk.Sighting {
	s := sdk.Sighting{
		Source:  sourceSearch,
		Locator: magnet(f.sha1),
		Title:   most(f.names),
		Size:    most(f.sizes),
		Holder:  fmt.Sprintf("%s answered %s with this file", count(len(f.programs), "program", "programs"), asked),
		Copies:  len(f.programs),
		Names:   []sdk.Name{{Scheme: "sha1", Value: f.sha1}},
		Proof:   sdk.Asserted,
	}
	if tth := most(f.tths); tth != "" {
		s.Names = append(s.Names, sdk.Name{Scheme: "tth", Value: tth})
	}
	return s
}

// sorted returns the files, the one most programs answered with first.
func (g *gathered) sorted() []*file {
	g.mu.Lock()
	defer g.mu.Unlock()
	list := make([]*file, 0, len(g.files))
	for _, f := range g.files {
		list = append(list, f)
	}
	slices.SortFunc(list, func(a, b *file) int {
		return cmp.Or(cmp.Compare(len(b.programs), len(a.programs)), cmp.Compare(a.arrived, b.arrived))
	})
	return list
}

// summary says what was gathered, for the conversation.
func (g *gathered) summary() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	said := count(len(g.programs), "program", "programs") + " answered"
	if len(g.kinds) > 0 {
		// Which kinds of program: the letters each signs its answers with, most first.
		kinds := make([]string, 0, len(g.kinds))
		for letters := range g.kinds {
			kinds = append(kinds, letters)
		}
		slices.SortFunc(kinds, func(a, b string) int { return cmp.Or(cmp.Compare(g.kinds[b], g.kinds[a]), cmp.Compare(a, b)) })
		for i, letters := range kinds[:min(len(kinds), maxKinds)] {
			kinds[i] = fmt.Sprintf("%d %s", g.kinds[letters], letters)
		}
		said += " (by the letters of their kind: " + strings.Join(kinds[:min(len(kinds), maxKinds)], ", ") + ")"
	}
	said += fmt.Sprintf(", naming %s with a SHA-1", count(len(g.files), "file", "files"))
	for _, left := range []struct {
		n    int
		what string
	}{
		{g.unnamed, "without a SHA-1"},
		{g.partial, "of a file its holder has only a part of"},
		{g.beyond, "beyond what one question keeps"},
	} {
		if left.n > 0 {
			said += fmt.Sprintf("; %s %s %s left out", count(left.n, "result", "results"), left.what, plural(left.n, "is", "are"))
		}
	}
	if g.unread > 0 {
		said += fmt.Sprintf("; %s could not be read", count(g.unread, "answer", "answers"))
	}
	return said
}

// magnet is the locator of a copy on Gnutella: the magnet link of its SHA-1, in base32 as
// the network writes it.
func magnet(sha1 string) string {
	return "magnet:?xt=urn:sha1:" + sdk.Name{Scheme: "sha1", Value: sha1}.Base32()
}

// words makes the text of a question of what the user typed: one line of valid UTF-8, of
// at most 200 bytes.
func words(typed string) (string, error) {
	text := cutBytes(clean(typed, maxText), maxText)
	if len(text) < minText {
		return "", fmt.Errorf("%w: Gnutella takes a question of %d letters or more, and was given %s", sdk.ErrUnsupported, minText, strconv.Quote(text))
	}
	return text, nil
}

// visits puts one question to the ultrapeers behind the doors, sideBySide at a time, and
// returns how many took it. A door that turns strata away makes room for the next, and
// the hosts it names instead of itself stand behind the others.
func (c *call) visits(e *entry, text string, found *gathered) (took int) {
	var (
		mu     sync.Mutex
		queue  = slices.Clone(e.doors)
		tries  int
		number int
		busy   time.Duration // the shortest rest of a door that was left alone
		seen   = map[string]bool{}
	)
	for _, d := range queue {
		seen[d.addr] = true
	}
	next := func() (door, string, bool) {
		mu.Lock()
		defer mu.Unlock()
		if len(queue) == 0 || tries == maxTries || c.n.host.Now().Sub(c.began) > beginBy || c.ctx.Err() != nil {
			return door{}, "", false
		}
		d := queue[0]
		queue = queue[1:]
		tries++
		if d.row != nil {
			return d, d.addr, true
		}
		number++
		return d, "ultrapeer " + strconv.Itoa(number), true
	}
	var visiting sync.WaitGroup
	for range sideBySide {
		visiting.Go(func() {
			defer c.contain()
			for {
				d, name, ok := next()
				if !ok {
					return
				}
				how, away := c.visit(d, name, text, found)
				mu.Lock()
				switch how {
				case asked:
					took++
					if d.row != nil {
						c.failedAt(e, d, nil) // it did not answer a ping, and took a connection
					}
				case resting:
					tries-- // nobody was connected to
					if busy == 0 || away.wait < busy {
						busy = away.wait
					}
				case turned:
					for _, more := range away.more {
						if addr := more.String(); !seen[addr] && c.resting(aside(addr)) == 0 {
							seen[addr] = true
							queue = append(queue, door{addr: addr, at: more})
							c.heardOf(more)
						}
					}
				}
				if how != asked {
					c.failedAt(e, d, away.err)
				}
				mu.Unlock()
				if how == asked {
					return
				}
			}
		})
	}
	visiting.Wait()
	c.mu.Lock()
	if took == 0 && busy > 0 && (e.resting == 0 || busy < e.resting) {
		e.resting = busy
	}
	c.mu.Unlock()
	return took
}

// failedAt notes why a door did not open: for a host the user named that is the row's
// failure, and for anybody else it is remembered once, for a call that got in nowhere.
func (c *call) failedAt(e *entry, d door, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case d.row != nil && err == nil:
		delete(e.failed, d.row.row.ID)
	case d.row != nil:
		e.failed[d.row.row.ID] = err
	case e.turned == nil:
		e.turned = err
	}
}

// forget drops an ultrapeer that could not be connected to from what is kept.
func (c *call) forget(d door) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entry != nil && d.at.IsValid() {
		delete(c.entry.known, d.at)
		c.entry.learned = true
	}
}

// took notes that an ultrapeer took strata as a leaf: it is kept, and asked first the
// next time.
func (c *call) took(d door) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entry == nil || !d.at.IsValid() {
		return
	}
	now := c.n.host.Now()
	u := c.entry.known[d.at]
	if u == nil {
		u = &ultrapeer{addr: d.at, room: 1}
		c.entry.known[d.at] = u
	}
	u.heard, u.worked = now, now
	c.entry.learned = true
}

// heardOf notes an ultrapeer another one named instead of itself: it is kept as a host,
// and pinged before it is trusted the next time.
func (c *call) heardOf(at netip.AddrPort) {
	if c.entry == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entry.known[at] == nil {
		c.entry.known[at] = &ultrapeer{addr: at, heard: c.n.host.Now()}
		c.entry.learned = true
	}
}

// keepEntry stores the ultrapeers a call knows after it, if it learned anything.
func (c *call) keepEntry(e *entry) {
	c.mu.Lock()
	if !e.learned {
		c.mu.Unlock()
		return
	}
	list := make([]ultrapeer, 0, len(e.known))
	for _, u := range e.known {
		list = append(list, *u)
	}
	c.mu.Unlock()
	c.keepUltrapeers(list)
}
