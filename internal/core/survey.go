package core

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/SaibotiX/strata/internal/config"
	"github.com/SaibotiX/strata/internal/engine"
	"github.com/SaibotiX/strata/internal/ledger"
	"github.com/SaibotiX/strata/internal/state"
	"github.com/SaibotiX/strata/sdk"
)

const (
	// surveyMemory is how long a survey is kept for replay: a reloaded or restored tab
	// within this time shows the same survey instead of asking every network again.
	surveyMemory = 10 * time.Minute
	// sightingLimit is how many sightings a network is asked for.
	sightingLimit = 50
	// maxWords bounds a question by words.
	maxWords = 300
	// defaultPerHour is the unattended budget of a network that declares none.
	defaultPerHour = 30
	// defaultBusy is how long a network that said "slow down" without a time is left alone.
	defaultBusy = 15 * time.Minute
)

// Search puts a question by words to every network. Asking the same words again within a
// few minutes returns the survey that is already there.
func (c *Core) Search(words string) (*Survey, error) {
	words = strings.Join(strings.Fields(words), " ")
	if words == "" {
		return nil, fmt.Errorf("%w: type what you are looking for", ErrInvalid)
	}
	if len(words) > maxWords {
		return nil, fmt.Errorf("%w: that is too long to ask for; use fewer words", ErrInvalid)
	}
	return c.start("words:"+strings.ToLower(words), false, func() (engine.Question, []engine.Target, error) {
		query := sdk.Query{Text: words, Limit: sightingLimit}
		var targets []engine.Target
		for _, n := range c.all() {
			t := c.target(n, false)
			if t.Skip == "" && !n.plugin.Manifest.Search {
				t.Skip, t.SkipMessage = sdk.ReasonUnsupported, "Cannot be searched by words, only asked about a file."
			}
			t.Query = query
			targets = append(targets, c.opened(n, t))
		}
		return engine.Question{Words: words}, targets, nil
	}, nil)
}

// Locate asks every network who has exactly the bytes of a library file, and books the
// answers in the ledger. Unless fresh is set, a survey of the same file from the last few
// minutes is returned instead.
func (c *Core) Locate(fileID string, fresh bool) (*Survey, error) {
	return c.locate(fileID, fresh, false)
}

func (c *Core) locate(fileID string, fresh, unattended bool) (*Survey, error) {
	if _, err := c.ledger.File(fileID); err != nil {
		return nil, err // also for a file removed since its last survey, which must not be replayed
	}
	return c.start("file:"+fileID, fresh, func() (engine.Question, []engine.Target, error) {
		file, err := c.ledger.File(fileID)
		if err != nil {
			return engine.Question{}, nil, err
		}
		var targets []engine.Target
		for _, n := range c.all() {
			t := c.target(n, unattended)
			var ask []sdk.Namer
			if t.Skip == "" {
				ask = c.forLocate(&t, n, file)
			}
			if t.Skip == "" && unattended {
				c.pace(&t, n.plugin.Manifest)
			}
			if t = c.opened(n, t); t.Skip == "" && len(ask) > 0 {
				t.Network = &named{Network: t.Network, core: c, host: n.host, file: file, namers: ask}
			}
			targets = append(targets, t)
		}
		return engine.Question{Passport: &engine.Passport{Size: file.Size, Names: file.Names, Pieces: c.pieces(file)}}, targets, nil
	}, func(r engine.Result) {
		if r.State.Outcome == engine.Skipped {
			return // nothing was asked, so there is nothing to book
		}
		// A file removed while it was being surveyed has no ledger to book into.
		if err := c.ledger.Record(fileID, c.now(), r); err != nil && err != ledger.ErrNoFile {
			c.problem(fmt.Errorf("booking what %s answered: %w", r.Network, err))
		}
	})
}

// start returns the survey remembered under key, or builds and starts a new one. book, if
// set, runs for each network when that network has ended: a network that takes long keeps
// no other's answer waiting.
func (c *Core) start(key string, fresh bool, build func() (engine.Question, []engine.Target, error), book func(engine.Result)) (*Survey, error) {
	now := c.now()
	for {
		c.mu.Lock()
		for k, r := range c.running {
			if ended(r.survey.Survey) && (r.stale || now.Sub(r.started) > surveyMemory) {
				delete(c.running, k)
			}
		}
		r, ok := c.running[key]
		c.mu.Unlock()
		if !ok || (fresh && ended(r.survey.Survey)) {
			break
		}
		if !fresh || !r.stale {
			return r.survey, nil
		}
		// Asked anew while a survey runs that was begun before the question changed: two
		// surveys of one file at once would ask every server twice, so this one waits for
		// the other to end and then asks with what the user gave since.
		select {
		case <-r.survey.Settled():
		case <-c.life.Done():
			return nil, fmt.Errorf("strata is shutting down")
		}
	}

	question, targets, err := build()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if r, ok := c.running[key]; ok && !ended(r.survey.Survey) {
		return r.survey, nil // someone else started it meanwhile
	}
	if c.life.Err() != nil {
		return nil, fmt.Errorf("strata is shutting down")
	}
	each := func(r engine.Result) {
		c.noteBusy(r)
		if book != nil {
			book(r)
		}
	}
	survey := &Survey{Survey: engine.Start(c.life, question, targets, engine.Options{Ended: each}), settled: make(chan struct{})}
	c.running[key] = &remembered{survey: survey, started: now}
	c.surveys.Add(1)
	go func() {
		defer c.surveys.Done()
		defer close(survey.settled)
		<-survey.Done()
	}()
	return survey, nil
}

// forget drops the finished surveys kept for replay. After a change of settings, sources,
// links or plugins they would show answers the networks no longer give. A survey that
// still runs was begun before the change: it is marked, so that it is not replayed either
// once it has ended, and a question asked anew does not join it (start).
func (c *Core) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, r := range c.running {
		if ended(r.survey.Survey) {
			delete(c.running, key)
		} else {
			r.stale = true
		}
	}
}

func ended(s *engine.Survey) bool {
	select {
	case <-s.Done():
		return true
	default:
		return false
	}
}

// target decides whether a network is asked at all, for reasons that hold for any question.
func (c *Core) target(n *network, unattended bool) engine.Target {
	m := n.plugin.Manifest
	cfg, secrets := c.store.Config().Networks[m.ID], c.store.Secrets(m.ID)
	t := engine.Target{Manifest: m, SourceNames: sourceNames(m, cfg, secrets)}
	busyUntil := c.busyUntil(m.ID)
	switch ready, missing := readiness(m, cfg, secrets); {
	case cfg.Off:
		t.Skip, t.SkipMessage = engine.ReasonOff, "Switched off."
	case !ready:
		t.Skip, t.SkipMessage = sdk.ReasonNotReady, missing
	case busyUntil.After(c.now()):
		t.Skip, t.SkipMessage = sdk.ReasonBusy, "Asked strata to slow down. It can be asked again at "+busyUntil.Local().Format("15:04")+"."
	case unattended && !m.Pace.Unattended:
		t.Skip, t.SkipMessage = engine.ReasonUnattended, "Is only asked while you are here."
	}
	return t
}

// forLocate fills in the question by bytes as this network may see it: only the names it
// can be asked by, the file's name and the names made from it only if the user allows, the
// copies it showed before, and of the user's links those it can check and may be told. It
// returns the namers that are to ask a program of the user's for a name the file lacks,
// before the network is asked (asked.go).
func (c *Core) forLocate(t *engine.Target, n *network, file ledger.File) []sdk.Namer {
	m := n.plugin.Manifest
	t.File = sdk.File{Size: file.Size, Limit: sightingLimit}
	byLabel, withheld := false, false
	fromBytes := c.fromBytes()
	own := map[[2]string]bool{}
	for _, namer := range n.plugin.Namers {
		own[[2]string{namer.Scheme, namer.Profile}] = true
	}
	for _, scheme := range m.Locate {
		if scheme == sdk.Label {
			byLabel = true
			continue
		}
		for _, n := range file.Names {
			fromName := n.Profile != "" && !fromBytes[[2]string{n.Scheme, n.Profile}]
			switch {
			case n.Scheme != scheme:
			case !file.ByName && fromName:
				withheld = true // made from the file's name, which the user keeps private
			default:
				t.File.Names = append(t.File.Names, n)
				// A name the network's own namer made from the file's name comes with
				// that name: the network may have to say both, as Hyphanet asks for a
				// key under the file's name. Its namer was told the name already.
				byLabel = byLabel || fromName && own[[2]string{n.Scheme, n.Profile}]
			}
		}
	}
	if byLabel && file.ByName {
		t.File.Label = file.Label
	}
	leads, err := c.ledger.Leads(file.ID)
	if err != nil {
		t.Skip, t.SkipMessage = sdk.ReasonFailed, "The ledger could not be read: "+err.Error()
		return nil
	}
	var links []string
	for _, lead := range leads {
		if takes(m, lead.Link) && mayLearn(m, lead) {
			links = append(links, lead.Link)
		}
	}
	known, err := c.ledger.Known(file.ID, m.ID, links)
	if err != nil {
		t.Skip, t.SkipMessage = sdk.ReasonFailed, "The ledger could not be read: "+err.Error()
		return nil
	}
	if !file.ByName {
		all := len(known)
		known = withoutGuessed(known, links, m, file, fromBytes)
		withheld = withheld || len(known) < all
	}
	t.File.Known = known
	if t.Held, err = c.ledger.Held(file.ID, m.ID); err != nil {
		t.Skip, t.SkipMessage = sdk.ReasonFailed, "The ledger could not be read: "+err.Error()
		return nil
	}
	if t.Unseen, err = c.ledger.Unseen(file.ID, m.ID, links); err != nil {
		t.Skip, t.SkipMessage = sdk.ReasonFailed, "The ledger could not be read: "+err.Error()
		return nil
	}
	ask := c.asking(n, file)
	withheld = withheld || ask.private
	if len(t.File.Names) == 0 && t.File.Label == "" && len(known) == 0 && len(ask.now) == 0 {
		t.Skip = engine.ReasonNoName
		// A network that checks links is asked through those too: without the sentence a
		// reader would take the file's name for the only way in.
		links := ""
		if len(m.Leads) > 0 {
			links = " (" + strings.Join(m.Leads, ":, ") + ":)"
		}
		switch {
		case byLabel && !file.ByName && links != "":
			t.SkipMessage = "Is asked by file name, which is kept private for this file, or about a link you give the file" + links + "."
		case byLabel && !file.ByName:
			t.SkipMessage = "Can only be asked by file name, and this file's name is kept private."
		case withheld && links != "":
			t.SkipMessage = "Is asked by names made from the file's name, which is kept private for this file, or about a link you give the file" + links + "."
		case withheld:
			t.SkipMessage = "Can only be asked by names made from the file's name, and this file's name is kept private."
		case ask.off != "" && links != "":
			t.SkipMessage = "Is asked about a link you give the file" + links + ", or by the file's bytes once \"" + ask.off + "\" is switched on in its settings."
		case ask.off != "":
			t.SkipMessage = "Is asked by the file's bytes once \"" + ask.off + "\" is switched on in its settings."
		case ask.unread && links != "":
			t.SkipMessage = "Is asked about a link you give the file" + links + ". To ask by the file's bytes it must be handed the file, and this one came through the browser: strata kept none of it. Follow the file by its path instead."
		case ask.unread:
			t.SkipMessage = "Must be handed the file to ask by its bytes, and this one came through the browser: strata kept none of it. Follow the file by its path instead."
		case len(m.Locate) == 0 && links != "":
			t.SkipMessage = "Is asked only about a link you give the file" + links + "."
		case len(m.Locate) == 0:
			t.SkipMessage = "Can be searched by words, but not asked about a file."
		case links != "":
			t.SkipMessage = "Cannot be asked by any name this file has, only about a link you give the file" + links + "."
		default:
			t.SkipMessage = "Cannot be asked by any name this file has."
		}
	}
	return ask.now
}

// withoutGuessed leaves out the copies a network showed for a name made from the file's
// name, for a file whose name the user keeps private. Such a copy states that name, and
// its locator is made of it: asked about again, it would tell what stays on this computer.
// A copy does not say which name it was found by, so every copy
// is left out that states a name of a scheme the network is asked by and in which this
// file has a name made from its name. A scheme the file has no name in at all, and no
// namer here makes names in from the bytes alone, is treated the same: the copy was found
// by a name the file had once, and nothing says any more what that name was made from (a
// file read again by a strata without the namer loses the name and keeps the copy).
// A copy a link led to stays: the link is the user's own word and is handed over with it.
// So does a copy that stands at a link's own text, as a network reports one whose links
// are its names (a Hyphanet key): it stands for the link, which would otherwise not be
// asked about at all. What is left out stays in the ledger as it was last seen, and is
// asked about again once the name may be told.
func withoutGuessed(known []sdk.Sighting, links []string, m sdk.Manifest, file ledger.File, fromBytes map[[2]string]bool) []sdk.Sighting {
	guessed := map[string]bool{}
	for _, scheme := range m.Locate {
		guessed[scheme] = scheme != sdk.Label
	}
	for key := range fromBytes {
		guessed[key[0]] = false
	}
	for _, n := range file.Names {
		guessed[n.Scheme] = false
	}
	for _, n := range file.Names {
		if n.Profile != "" && !fromBytes[[2]string{n.Scheme, n.Profile}] {
			guessed[n.Scheme] = true
		}
	}
	kept := known[:0:0]
	for _, k := range known {
		if k.Via != "" || slices.Contains(links, k.Locator) || !slices.ContainsFunc(k.Names, func(n sdk.Name) bool { return guessed[n.Scheme] }) {
			kept = append(kept, k)
		}
	}
	return kept
}

// pace applies a network's hourly budget for surveys that run while the user is away.
func (c *Core) pace(t *engine.Target, m sdk.Manifest) {
	limit := m.Pace.PerHour
	if limit <= 0 {
		limit = defaultPerHour
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	recent := c.paced[m.ID][:0]
	for _, at := range c.paced[m.ID] {
		if now.Sub(at) < time.Hour {
			recent = append(recent, at)
		}
	}
	if len(recent) >= limit {
		c.paced[m.ID] = recent
		t.Skip, t.SkipMessage = sdk.ReasonBusy, "Has been asked as often this hour as it allows in the background."
		return
	}
	c.paced[m.ID] = append(recent, now)
}

// opened attaches the open network to a target that is to be asked.
func (c *Core) opened(n *network, t engine.Target) engine.Target {
	if t.Skip != "" {
		return t
	}
	session, err := n.session()
	if err != nil {
		t.Skip, t.SkipMessage = sdk.ReasonOf(err), "Could not be started: "+err.Error()
		if t.Skip == sdk.ReasonFailed {
			t.Skip = sdk.ReasonNotReady
		}
		return t
	}
	t.Network = session
	return t
}

// A network that asked as a whole to be left alone is left alone until the time it named,
// also by a strata that was stopped and started since: the wish is kept in the state
// store, in a part of the core's own, in the form and under the bound every plugin keeps
// a server's wish by (sdk.Rest). No plugin's id starts with a dot.
const coreKeeps = ".core"

// memory is the core's part of the state store with the core's clock.
type memory struct {
	*state.Kept
	now func() time.Time
}

func (m memory) Now() time.Time { return m.now() }

func (c *Core) memory() memory { return memory{c.state.For(coreKeeps, c.now), c.now} }

// noteBusy remembers that a network asked to be left alone, and for how long.
func (c *Core) noteBusy(r engine.Result) {
	if !r.Busy {
		return
	}
	wait := r.RetryAfter
	if wait <= 0 {
		wait = defaultBusy
	}
	if err := sdk.Rest(c.memory(), r.Network, wait); err != nil {
		c.problem(fmt.Errorf("that %s asked to be left alone could not be kept: %w", r.Network, err))
	}
}

// busyUntil returns the time before which a network is not to be asked, and the zero time
// where it may be. A store that cannot be read is no wish: the network is asked.
func (c *Core) busyUntil(network string) time.Time {
	wait, err := sdk.Resting(c.memory(), network)
	if err != nil {
		c.problem(fmt.Errorf("whether %s asked to be left alone could not be read: %w", network, err))
	}
	if wait <= 0 {
		return time.Time{}
	}
	return c.now().Add(wait)
}

// problem reports a fault that has no caller to return to.
func (c *Core) problem(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.problems = append(c.problems, err.Error())
	if len(c.problems) > 20 {
		c.problems = c.problems[len(c.problems)-20:]
	}
}

// Problems returns faults that happened in the background, oldest first, and forgets them.
func (c *Core) Problems() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.problems
	c.problems = nil
	return out
}

// CheckView is the answer to "do this network's settings and logins work?". OK says that
// nothing failed. A source in Sources with the reason "paced" did not fail either: it was
// not asked again so soon, and nothing is known of it from this check.
type CheckView struct {
	OK      bool            `json:"ok"`
	Message string          `json:"message,omitempty"`
	Sources []engine.Source `json:"sources"`
	Trace   []string        `json:"trace"`
}

// Check tries a network's settings and logins without asking for anything.
func (c *Core) Check(ctx context.Context, id string) (CheckView, error) {
	n, err := c.network(id)
	if err != nil {
		return CheckView{}, err
	}
	m := n.plugin.Manifest
	cfg, secrets := c.store.Config().Networks[id], c.store.Secrets(id)
	view := CheckView{Sources: []engine.Source{}, Trace: []string{}}
	if ready, missing := readiness(m, cfg, secrets); !ready {
		view.Message = missing
		return view, nil
	}
	session, err := n.session()
	if err != nil {
		view.Message = err.Error()
		return view, nil
	}
	ctx, cancel := context.WithTimeout(ctx, sdk.DefaultPatience)
	defer cancel()
	sink := &checkSink{view: &view, names: sourceNames(m, cfg, secrets)}
	err = session.Check(ctx, sink)
	sink.close()
	// A row that strata's own pace leaves alone (sdk.Paced) has not failed: it was not
	// asked again so soon, and its sentence says so. A check that ends so as a whole tried
	// nobody and found no fault.
	view.OK = err == nil || sdk.ReasonOf(err) == sdk.ReasonPaced
	for _, source := range view.Sources {
		view.OK = view.OK && source.Reason == sdk.ReasonPaced
	}
	if err != nil {
		view.Message = err.Error()
	}
	return view, nil
}

// sourceNames maps what a network reports its sources under to what people read: a row's
// id to the row's name, and a word of the plugin's own for a source that is no row to the
// name its manifest gives it.
func sourceNames(m sdk.Manifest, cfg config.Network, secrets map[string]string) map[string]string {
	names := map[string]string{}
	for word, name := range m.SourceWords {
		names[word] = name
	}
	for _, r := range rows(m, cfg, secrets) {
		names[r.ID] = r.Name
	}
	return names
}

// Handoff makes the file another program needs to fetch a sighting.
func (c *Core) Handoff(ctx context.Context, id string, s sdk.Sighting) (sdk.Document, error) {
	n, err := c.network(id)
	if err != nil {
		return sdk.Document{}, err
	}
	if s.Handoff == "" {
		return sdk.Document{}, fmt.Errorf("%w: this copy has no file to hand to another program", ErrInvalid)
	}
	cfg := c.store.Config().Networks[id]
	if cfg.Off {
		return sdk.Document{}, fmt.Errorf("%w: %s is switched off", ErrInvalid, n.plugin.Manifest.Name)
	}
	session, err := n.session()
	if err != nil {
		return sdk.Document{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, sdk.DefaultPatience)
	defer cancel()
	return session.Handoff(ctx, s)
}
