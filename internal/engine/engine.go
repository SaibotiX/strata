// Package engine runs surveys: it puts one question to many networks at once, each under
// its own deadline, and turns what they report into one ordered stream of events. It keeps
// nothing: booking results is the caller's business.
package engine

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/url"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// Outcome is how asking one network ended. Only Found and Nothing are evidence about the
// file; the others say why there is none.
type Outcome string

const (
	Asking Outcome = "asking"
	// Found: at least one copy was sighted (for a locate: one that is the file).
	Found Outcome = "found"
	// Nothing: the network holds no copy, and that is proven: every copy it held before
	// is gone by its holder's own word, or the network as a whole said no.
	Nothing Outcome = "nothing"
	// Unsure: the network showed no copy, which proves nothing: peers were silent, only
	// some of its sources said no, copies could only be matched by file name, or only
	// somebody other than a holder says a copy is there.
	Unsure Outcome = "unsure"
	// Failed: the network could not be asked. Reason says why.
	Failed Outcome = "failed"
	// Skipped: the network was not asked. Reason says why.
	Skipped Outcome = "skipped"
)

// Reasons for Skipped, beside the sdk.Reason values used for Failed.
const (
	ReasonOff        sdk.Reason = "off"        // the user switched the network off
	ReasonNoName     sdk.Reason = "no-name"    // the network cannot be asked by any name the file has
	ReasonCrash      sdk.Reason = "crash"      // the plugin itself broke
	ReasonUnattended sdk.Reason = "unattended" // the network must not be asked while the user is away
)

// Question is what a survey asks. Exactly one of Words and Passport is set.
type Question struct {
	// Words asks by words.
	Words string
	// Passport asks for exactly these bytes; sightings are judged against it.
	Passport *Passport
}

// Target is one network a survey addresses.
type Target struct {
	Manifest sdk.Manifest
	// Network is the open network; nil when Skip is set.
	Network sdk.Network
	// Skip, when set, says why the network is not asked; SkipMessage says it for people.
	Skip        sdk.Reason
	SkipMessage string
	// Query is the question by words as this network gets it.
	Query sdk.Query
	// File is the question by bytes as this network may see it: only the names it can
	// be asked by, the label only if the user allows, and the copies it reported before.
	File sdk.File
	// Held lists the copies this network held at the last survey that count as the
	// file. When each of them is reported gone, the network has forgotten the file.
	Held []Held
	// Unseen lists the user's links in File.Known that never led to a copy at their own
	// address. A "no" about one of them is no copy that went.
	Unseen []string
	// SourceNames maps source row ids to what people call the rows.
	SourceNames map[string]string
}

// Held identifies a copy a network held: the source that showed it and its locator.
type Held struct {
	Source, Locator string
}

// Options tune a survey.
type Options struct {
	// Ended, if set, is called once for each network that was asked, when it has ended and
	// before the event that says so: whoever reads that event finds done what Ended does.
	// It runs on the goroutine that asked the network; the others go on meanwhile.
	Ended func(Result)
}

// Limits on what one network may pour into a survey, so that a faulty or hostile plugin
// cannot exhaust memory or bury the interface.
const (
	MaxSightings = 500
	// MaxHeld is how many different statements of pieces one network has held against the
	// file in one question: each is one more read of the whole file. Copies that state the
	// same pieces, as several sources of one torrent do, count once.
	MaxHeld       = 8
	MaxTraceLines = 2000
	MaxLineLength = 2000
)

// Kind is the kind of an Event.
type Kind string

const (
	KindState    Kind = "state"    // a network began, ended or was skipped
	KindTrace    Kind = "trace"    // one line of a network's conversation
	KindSighting Kind = "sighting" // a copy
	KindGone     Kind = "gone"     // a known copy is no longer there
	KindSource   Kind = "source"   // one source held nothing, or failed
	KindDone     Kind = "done"     // every network has ended; the last event of a survey
)

// Event is one thing that happened in a survey. Seq numbers events from 0 without gaps.
type Event struct {
	Seq      int       `json:"seq"`
	Network  string    `json:"network,omitempty"`
	Kind     Kind      `json:"kind"`
	State    *State    `json:"state,omitempty"`
	Trace    string    `json:"trace,omitempty"`
	Sighting *Sighting `json:"sighting,omitempty"`
	Gone     *Gone     `json:"gone,omitempty"`
	Source   *Source   `json:"source,omitempty"`
}

// State is where one network stands in a survey.
type State struct {
	Outcome Outcome    `json:"outcome"`
	Reason  sdk.Reason `json:"reason,omitempty"`  // for failed and skipped
	Message string     `json:"message,omitempty"` // for people
	Found   int        `json:"found"`             // copies that count as the file (or as results)
	Said    int        `json:"said"`              // copies somebody other than their holder says are the file
	ByName  int        `json:"by_name"`           // copies with nothing to compare: by file name, or at a link
	Other   int        `json:"other"`             // copies whose names, size or pieces say they are other bytes
	Gone    int        `json:"gone"`              // known copies that are no longer there
	Millis  int64      `json:"millis"`            // how long the network took
}

// Sighting is a copy as the survey reports it: what the network said, and the core's
// judgement of it.
type Sighting struct {
	sdk.Sighting
	// Match is empty in a survey by words.
	Match      Match  `json:"match,omitempty"`
	SourceName string `json:"source_name,omitempty"`
}

// Gone says a known copy is no longer there.
type Gone struct {
	Source     string `json:"source,omitempty"`
	SourceName string `json:"source_name,omitempty"`
	Locator    string `json:"locator"`
	// Proof is the proof the copy was known by. Of a copy on hearsay it is the statement
	// that is gone: nobody who holds the copy has said anything.
	Proof sdk.Proof `json:"proof,omitempty"`
	// Never says that no copy was ever seen there: the locator is a link of the user's,
	// and its holder said that nothing is there. Nothing went.
	Never bool `json:"never,omitempty"`
}

// Source is how one source of a network answered, when it held nothing or failed.
type Source struct {
	Source     string     `json:"source,omitempty"`
	SourceName string     `json:"source_name,omitempty"`
	Outcome    Outcome    `json:"outcome"` // Nothing or Failed
	Reason     sdk.Reason `json:"reason,omitempty"`
	Message    string     `json:"message,omitempty"`
}

// Result is everything one network contributed to a survey.
type Result struct {
	Network   string
	State     State
	Sightings []Sighting
	Gone      []Gone
	Sources   []Source
	// Unsure says that a source was asked properly and ended without a copy and without
	// a "no" (sdk.Unsure): the network was asked, and what it holds is not known.
	Unsure bool
	// Busy says the network as a whole asked to be left alone, and RetryAfter for how
	// long, if it said. One busy source among others does not set it: pausing a single
	// source is the plugin's own business.
	Busy       bool
	RetryAfter time.Duration
}

// Survey is one question put to many networks. It is safe for concurrent use.
type Survey struct {
	mu      sync.Mutex
	events  []Event
	results []Result
	changed chan struct{} // closed and replaced whenever events grow
	done    chan struct{} // closed after the last event
}

// Start puts the question to every target at once and returns immediately. Each network
// has the patience its manifest names (sdk.Manifest.Deadline). The survey runs until every
// network has ended or ctx is cancelled.
func Start(ctx context.Context, q Question, targets []Target, opts Options) *Survey {
	s := &Survey{changed: make(chan struct{}), done: make(chan struct{})}
	s.results = make([]Result, len(targets))
	var running sync.WaitGroup
	for i, target := range targets {
		running.Add(1)
		go func() {
			defer running.Done()
			result := s.ask(ctx, q, target, opts)
			s.mu.Lock()
			s.results[i] = result
			s.mu.Unlock()
		}()
	}
	go func() {
		running.Wait()
		s.emit(Event{Kind: KindDone})
		close(s.done)
	}()
	return s
}

// Done is closed when every network has ended and the last event was emitted.
func (s *Survey) Done() <-chan struct{} { return s.done }

// Results returns what each network contributed, in the order of the targets. It is
// complete once Done is closed.
func (s *Survey) Results() []Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Result(nil), s.results...)
}

// Follow calls yield for every event from sequence number from on, in order: first those
// that already happened, then new ones as they happen. It returns nil after the survey's
// last event, or the first error from yield or ctx.
func (s *Survey) Follow(ctx context.Context, from int, yield func(Event) error) error {
	for {
		s.mu.Lock()
		pending := append([]Event(nil), s.events[min(from, len(s.events)):]...)
		changed := s.changed
		s.mu.Unlock()
		for _, e := range pending {
			if err := yield(e); err != nil {
				return err
			}
			from = e.Seq + 1
			if e.Kind == KindDone {
				return nil
			}
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (s *Survey) emit(e Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e.Seq = len(s.events)
	s.events = append(s.events, e)
	close(s.changed)
	s.changed = make(chan struct{})
}

// ask puts the question to one network and returns its result.
func (s *Survey) ask(ctx context.Context, q Question, t Target, opts Options) Result {
	id := t.Manifest.ID
	if t.Skip != "" {
		state := State{Outcome: Skipped, Reason: t.Skip, Message: t.SkipMessage}
		s.emit(Event{Network: id, Kind: KindState, State: &state})
		return Result{Network: id, State: state}
	}
	s.emit(Event{Network: id, Kind: KindState, State: &State{Outcome: Asking}})
	began := time.Now()
	whole := ctx
	ctx, cancel := context.WithTimeout(ctx, t.Manifest.Deadline())
	defer cancel()

	sink := &sink{survey: s, target: t, question: q}
	err := call(ctx, q, t, sink)
	if err == nil && ctx.Err() != nil {
		err = ctx.Err() // the plugin returned nil although it was cut short
	}
	// A plugin may still report from goroutines it left behind: from here on it is ignored.
	// The copies that state pieces are held against the file now: that read is strata's
	// own work on the user's file and no part of the time the network had.
	result := sink.close(whole)

	state := State{Millis: time.Since(began).Milliseconds(), Gone: len(result.Gone)}
	for _, sighting := range result.Sightings {
		switch sighting.Match {
		case ByName:
			state.ByName++
		case Said:
			state.Said++
		case Different:
			state.Other++
		default: // Exact, Probable, or a survey by words, where every sighting is a result
			state.Found++
		}
	}
	// One source saying no proves absence at that source only. The network is without
	// the file when it said so as a whole (a "no" without a source), or when every copy
	// it held is now gone. A survey by words has nothing to prove: any "no" will do.
	// A source that failed is the network's answer only where no other source answered:
	// beside one that said "no", that a copy went, or whose search ended without a
	// find, the network was asked, and what it holds is not known.
	// So is one that showed a copy of other bytes: it answered, and that copy is not the file.
	proofOfAbsence, sourceFailure, answered := false, (*Source)(nil), len(result.Gone) > 0 || result.Unsure || state.Other > 0
	for i, source := range result.Sources {
		switch {
		case source.Outcome == Nothing && (source.Source == "" || q.Passport == nil):
			proofOfAbsence = true
		case source.Outcome == Nothing:
			answered = true
		case source.Outcome == Failed && sourceFailure == nil:
			sourceFailure = &result.Sources[i]
		}
	}
	if len(t.Held) > 0 {
		gone := map[Held]bool{}
		for _, g := range result.Gone {
			gone[Held{g.Source, g.Locator}] = true
		}
		lostAll := true
		for _, held := range t.Held {
			lostAll = lostAll && gone[held]
		}
		proofOfAbsence = proofOfAbsence || lostAll
	}
	switch {
	case state.Found > 0:
		state.Outcome = Found
		if err != nil {
			state.Message = "Stopped early: " + clean(err.Error())
		}
	case err != nil:
		state.Outcome, state.Reason, state.Message = Failed, sdk.ReasonOf(err), clean(err.Error())
		if panicked, ok := err.(*panicError); ok {
			state.Reason, state.Message = ReasonCrash, panicked.Error()
		}
	case state.Said > 0:
		state.Outcome = Unsure
		state.Message = "Somebody other than its holder says a copy is there. Anyone can say that, and nobody who holds the copy was asked."
	case state.ByName > 0 && state.Other > 0:
		state.Outcome = Unsure
		state.Message = otherBytes(state.Other) + " The rest was found by its file name or at a link you gave, " +
			"and this network gave nothing to compare the bytes with."
	case state.ByName > 0:
		state.Outcome = Unsure
		state.Message = "Found by its file name or at a link you gave, and this network gave nothing to compare the bytes with."
	case proofOfAbsence:
		state.Outcome = Nothing
	case sourceFailure != nil && !answered:
		state.Outcome, state.Reason, state.Message = Failed, sourceFailure.Reason, sourceFailure.Message
	case sourceFailure != nil:
		state.Outcome = Unsure
		state.Message = "Not every source could be asked: " + sourceFailure.Message
	case state.Other > 0:
		state.Outcome = Unsure
		state.Message = otherBytes(state.Other)
	default:
		state.Outcome = Unsure
	}
	if err != nil && sdk.ReasonOf(err) == sdk.ReasonBusy {
		result.Busy = true
		result.RetryAfter, _ = sdk.RetryAfter(err)
	}
	result.Network, result.State = id, state
	if opts.Ended != nil {
		opts.Ended(result)
	}
	s.emit(Event{Network: id, Kind: KindState, State: &state})
	return result
}

// otherBytes says of how many copies the network's own word is that they are not the file.
// It does not say how they were found: by a link, by a name, or under a hash that is the
// file's too.
func otherBytes(copies int) string {
	if copies == 1 {
		return "One copy holds other bytes than your file."
	}
	return fmt.Sprintf("%d copies hold other bytes than your file.", copies)
}

// call runs the plugin's method. A panic in a plugin must not take strata down: it becomes
// the network's failure.
func call(ctx context.Context, q Question, t Target, out sdk.Sink) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = &panicError{value: r, stack: string(debug.Stack())}
		}
	}()
	if q.Passport != nil {
		return t.Network.Locate(ctx, t.File, out)
	}
	return t.Network.Search(ctx, t.Query, out)
}

type panicError struct {
	value any
	stack string
}

func (e *panicError) Error() string {
	return fmt.Sprintf("The plugin for this network broke (%v). This is a fault in the plugin, not in what you asked.", e.value)
}

// sink turns what one network reports into events and into its Result.
type sink struct {
	survey   *Survey
	target   Target
	question Question

	mu     sync.Mutex
	closed bool
	traces int
	result Result
	seen   map[string]bool   // source + locator of sightings already reported
	claims map[[32]byte]bool // what was stated of pieces and is held against the file: MaxHeld at most
	stated []stated          // the copies that stated it, until the plugin's call has ended
}

// stated is a copy whose pieces are still to be held against the file: the sighting as it
// will be reported, and beside it what the plugin stated, pieces included.
type stated struct {
	sighting Sighting
	claim    sdk.Sighting
}

// close ends what the plugin may report, weighs the copies that state pieces, and returns
// the network's result. Each such copy costs a read of the whole file, which is why it
// waits until here: the plugin is not kept waiting inside Found while its peers time out,
// and a large file does not use up the time the network has. Where ctx has ended, strata
// is stopping or the survey was given up: nothing is read, and such a copy is judged by
// what else it states.
func (k *sink) close(ctx context.Context) Result {
	k.mu.Lock()
	k.closed = true
	waiting := k.stated
	k.stated = nil
	k.mu.Unlock()
	// Copies that state the same pieces share one read of the file.
	var file Passport
	if len(waiting) > 0 {
		file = *k.question.Passport
		type verdict struct {
			agree bool
			err   error
		}
		read, known := file.Pieces, map[[32]byte]verdict{}
		file.Pieces = func(claim sdk.Pieces) (bool, error) {
			key := claimKey(claim)
			if _, ok := known[key]; !ok {
				agree, err := read(claim)
				known[key] = verdict{agree, err}
			}
			return known[key].agree, known[key].err
		}
	}
	// Several sources that tell of one torrent give its copy the same title: what came of
	// the one read is said once.
	told := map[string]bool{}
	for _, copy := range waiting {
		if ctx.Err() != nil {
			copy.claim.Pieces = nil
		}
		match, said := file.weigh(copy.claim)
		copy.sighting.Match = match
		k.mu.Lock()
		if line := whose(copy.sighting) + ": " + said; said != "" && !told[line] {
			told[line] = true
			k.trace(line)
		}
		k.take(copy.sighting)
		k.mu.Unlock()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.result
}

// whose names a copy in a line of the conversation that is said after the plugin's own
// lines about it: by its title, or by its locator where it has none.
func whose(s Sighting) string {
	name := s.Title
	if name == "" {
		name = s.Locator
	}
	if cut := []rune(name); len(cut) > 80 {
		name = string(cut[:80]) + "…"
	}
	return name
}

func (k *sink) sourceName(source string) string {
	if name, ok := k.target.SourceNames[source]; ok {
		return name
	}
	return source
}

func (k *sink) Trace(line string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.closed {
		k.trace(line)
	}
}

// trace adds a line to the conversation. The caller holds k.mu.
func (k *sink) trace(line string) {
	if k.traces >= MaxTraceLines {
		return
	}
	k.traces++
	if k.traces == MaxTraceLines {
		line = "(the conversation is longer than strata shows)"
	}
	k.survey.emit(Event{Network: k.target.Manifest.ID, Kind: KindTrace, Trace: clean(line)})
}

func (k *sink) Found(found sdk.Sighting) {
	if !k.first(found) {
		return
	}
	// What a copy states of its pieces is weighed and goes no further: it can be
	// megabytes, and nothing that keeps or shows a copy needs it. Judging such a copy
	// reads the file again, which can take long: that waits until the call has ended.
	pieces := found.Pieces
	found.Pieces = nil
	found.Title, found.Holder, found.Handoff = clean(found.Title), clean(found.Holder), clean(found.Handoff)
	found.BornWitnessed = found.BornWitnessed && !found.Born.IsZero() // no date, nothing witnessed
	if !k.handed(found.Via) {
		found.Via = "" // a copy is tied only to a link this network was handed
	}
	if len(found.Memo) > sdk.MemoLimit {
		found.Memo = ""
	}
	if !opens(found.Address) {
		found.Address = ""
	}
	sighting := Sighting{Sighting: found, SourceName: k.sourceName(found.Source)}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return
	}
	if k.question.Passport != nil {
		claim := found
		claim.Pieces = pieces
		if k.question.Passport.reads(claim) {
			if k.holds(*pieces) {
				k.stated = append(k.stated, stated{sighting: sighting, claim: claim})
				return // weighed once the plugin's call has ended (close)
			}
			claim.Pieces = nil
			k.trace(fmt.Sprintf("%s: What this copy states of its pieces was not held against the file: "+
				"strata reads the file for %d different statements of pieces of one network in one question.", whose(sighting), MaxHeld))
		}
		sighting.Match, _ = k.question.Passport.weigh(claim) // nothing is read here
	}
	k.take(sighting)
}

// holds reports whether what a copy states of its pieces is held against the file, and
// counts it. The bound is on what is stated, not on copies: several sources that tell of
// one torrent state the same pieces, which is one read of the file. The caller holds k.mu.
func (k *sink) holds(claim sdk.Pieces) bool {
	key := claimKey(claim)
	if k.claims == nil {
		k.claims = map[[32]byte]bool{}
	}
	if !k.claims[key] && len(k.claims) >= MaxHeld {
		return false
	}
	k.claims[key] = true
	return true
}

// claimKey names what a copy states of its pieces: two copies with the same key state the
// same thing.
func claimKey(claim sdk.Pieces) [32]byte {
	sum := sha256.New()
	fmt.Fprintf(sum, "%s\x00%d\x00", claim.Scheme, claim.Length)
	sum.Write(claim.Digests)
	return [32]byte(sum.Sum(nil))
}

// take adds a copy to the result and tells the survey. The caller holds k.mu.
func (k *sink) take(sighting Sighting) {
	if len(k.result.Sightings) >= MaxSightings {
		return
	}
	k.result.Sightings = append(k.result.Sightings, sighting)
	k.survey.emit(Event{Network: k.target.Manifest.ID, Kind: KindSighting, Sighting: &sighting})
}

// first reports whether a sighting is one to take: the network is still asked, has room
// for it, and did not report this copy before. It counts the copy as reported.
func (k *sink) first(found sdk.Sighting) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed || len(k.result.Sightings) >= MaxSightings || found.Locator == "" {
		return false
	}
	key := found.Source + "\x00" + found.Locator
	if k.seen == nil {
		k.seen = map[string]bool{}
	}
	if k.seen[key] {
		return false // one sighting per copy
	}
	k.seen[key] = true
	return true
}

// handed reports whether the question gave the network this link: as a link to check, or
// as the link behind a copy it reported before. The second keeps a copy tied to its link
// when the network is no longer told the link itself.
func (k *sink) handed(link string) bool {
	for _, known := range k.target.File.Known {
		if known.Locator == link || known.Via == link {
			return true
		}
	}
	return false
}

func (k *sink) Gone(source, locator string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed || locator == "" {
		return
	}
	gone := Gone{Source: source, SourceName: k.sourceName(source), Locator: locator,
		Never: source == "" && slices.Contains(k.target.Unseen, locator)}
	for _, known := range k.target.File.Known {
		if known.Source == source && known.Locator == locator {
			gone.Proof = known.Proof
		}
	}
	k.result.Gone = append(k.result.Gone, gone)
	k.survey.emit(Event{Network: k.target.Manifest.ID, Kind: KindGone, Gone: &gone})
}

func (k *sink) Nothing(source string) {
	k.report(Source{Source: source, Outcome: Nothing})
}

// Unsure takes what sdk.Unsure reports: a source that was asked and proved nothing.
func (k *sink) Unsure(string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.closed {
		k.result.Unsure = true
	}
}

func (k *sink) Failed(source string, err error) {
	if err == nil {
		return
	}
	k.report(Source{Source: source, Outcome: Failed, Reason: sdk.ReasonOf(err), Message: clean(err.Error())})
}

func (k *sink) report(source Source) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return
	}
	source.SourceName = k.sourceName(source.Source)
	k.result.Sources = append(k.result.Sources, source)
	k.survey.emit(Event{Network: k.target.Manifest.ID, Kind: KindSource, Source: &source})
}

// opens reports whether an address a plugin gave for a copy is one the page may offer to
// open: a web address of one bounded line, with a host and without a login.
func opens(address string) bool {
	if len(address) > MaxLineLength || clean(address) != address {
		return false
	}
	u, err := url.Parse(address)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil
}

// clean makes text from a plugin safe to store and show: valid UTF-8, one line, bounded.
func clean(text string) string {
	text = strings.ToValidUTF8(text, "�")
	text = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, text)
	if len(text) > MaxLineLength {
		cut := MaxLineLength
		for cut > 0 && text[cut]&0xC0 == 0x80 {
			cut-- // do not split a multi-byte character
		}
		text = text[:cut] + "…"
	}
	return text
}
