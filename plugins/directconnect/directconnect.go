// Package directconnect is the strata network for Direct Connect, the file sharing network
// of 1999 and its two protocols, NMDC and ADC.
//
// Users of Direct Connect meet at hubs. A hub holds no index: a search goes to the hub,
// the hub passes it to the users who are logged in, and the programs of those who have a
// matching file answer. Files are named by their Tiger tree hash. strata only asks. It
// logs in as a client that cannot be reached, shares nothing, listens nowhere, and never
// contacts a user: the answers come back through the hub. One call is one conversation
// with each hub row: log in, search once, gather the answers for some seconds, leave.
//
// This file holds the manifest, what each kind of question does, and how the answers of
// many users become the copies of one hub. hub.go knows a row and the identity of a copy,
// session.go holds what both protocols share of a conversation, adc.go and nmdc.go speak
// them, identity.go is who strata is at ADC hubs, quiet.go a hub's wish to be left alone,
// charset.go the character sets of NMDC.
package directconnect

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the Direct Connect network.
var Plugin = sdk.Plugin{Manifest: manifest(), Open: open}

const (
	// program is what strata calls itself where a protocol asks which program is calling.
	// version is the version of this plugin, here and nowhere else: the manifest states
	// it, and it is what a hub is told where its protocol has a field for the version of
	// the program that speaks (ADC's "VE", the "V:" of an NMDC tag). It is the plugin that
	// speaks: built as a file it runs in a strata of any version, and is told none.
	// Neither word is another program's.
	program = "strata"
	version = "0.1.0"

	// hubKind is the one kind of source row: a hub.
	hubKind       = "hub"
	addressField  = "address"
	nickField     = "nick"
	passwordField = "password"
	plainField    = "plain"
	charsetField  = "charset"
	// scheme is the name Direct Connect knows a file by, and the only one it is asked by.
	scheme = "tth"
)

func manifest() sdk.Manifest {
	return sdk.Manifest{
		Contract: sdk.Contract,
		ID:       "directconnect",
		Version:  version,
		Name:     "Direct Connect",
		// The first Direct Connect program, whose protocol NMDC is, appeared in 1999.
		Born: 1999,
		Summary: "The file sharing network of Direct Connect: users meet at hubs, a hub passes a search to the users " +
			"who are logged in, and those who have the file answer, naming it by its Tiger tree hash.",
		Exposure: "Every hub that is switched on sees your internet address, the nick of its row and the words or the " +
			"Tiger tree hash you ask for, and passes the question on to all its users under that nick, at an ADC hub " +
			"often with your address. Every ADC hub sees the same id of this strata, so hubs that compare notes can " +
			"tell it is one program. Where the address is not adcs:// or nmdcs://, anyone on the way can read all of " +
			"it too. strata shares no file and contacts no user.",
		Search: true,
		Locate: []string{scheme},
		Sources: []sdk.SourceKind{{
			Kind: hubKind,
			Name: "Hub",
			Summary: "A hub of the Direct Connect network. strata names none: who runs a hub is seldom known, and what " +
				"its users share is theirs to answer for, so add only a hub you have reason to trust. strata logs in " +
				"under the nick, shares nothing, searches once and leaves. A hub that wants its users to share turns " +
				"such a guest away, and strata shows what it says.",
			Fields: []sdk.Field{
				{Key: addressField, Label: "Address", Kind: sdk.Text, Required: true,
					Help: "The hub's address as its keeper or a hub list gives it, like adcs://hub.example:1511 or dchub://hub.example:411."},
				{Key: nickField, Label: "Nick", Kind: sdk.Text, Default: defaultNick,
					Help: "The name you go by at this hub. Two users cannot have the same one at the same time."},
				{Key: passwordField, Label: "Password", Kind: sdk.Secret,
					Help: "Only for a nick that is registered at the hub. An ADC hub is never sent the password itself; an NMDC hub only on an encrypted connection whose certificate the address states (kp=) or the public authorities vouch for."},
				{Key: plainField, Label: "Allow password without encryption", Kind: sdk.Toggle, Default: "false",
					Help: "Leave off unless this hub has no nmdcs:// address: with it on, your password can be read on the way."},
				{Key: charsetField, Label: "Character set", Kind: sdk.Text,
					Help: "Only for a dchub:// or nmdcs:// hub whose names show wrong letters: what its users write in, like windows-1251 for Cyrillic."},
			},
			// No default rows. Who runs a hub is unknown, what a hub's users share is other
			// people's, and a hub's address changes: a row here would be strata's word for a
			// hub it knows nothing about.
		}},
		NeedsSource: true,
		// Only the hubs the user sees in the settings. A hub names its users and other hubs;
		// none of them is ever contacted.
		Reach: []string{"setting:" + hubKind + "." + addressField},
		// No Pace: no hub is asked while nobody watches. A question is a login that every
		// user of the hub sees come and go, hub software takes one a minute from a nick, and
		// no hub and no hub list states terms for a program.
		Patience: patience,
	}
}

// patience is how many seconds a question may take: the sum of what each of its steps
// may take, 106. A question that meets no rule of a hub takes eleven: a login of a second
// and the ten that answers are gathered for.
const patience = 61 + // until Verlihub lets the nick in again (pace.go)
	20 + // for the host to connect and to encrypt, ten each
	int(loginPatience/time.Second) + // 12
	int(settleTime/time.Second) + // 3, for an NMDC hub to show strata on its list: Verlihub is one
	int(gatherTime/time.Second) // 10

// network is Direct Connect, switched on. It holds no connection and nothing that lasts:
// every conversation begins and ends inside one call.
type network struct {
	sdk.Unsupported // no hand-off: a locator is the link every Direct Connect program takes
	host            sdk.Host
	// naming has the calls of one run take turns at making strata's identity.
	naming sync.Mutex
	// turns has them take turns at one hub: a hub knows a client by its nick and its id,
	// and takes a second login under either as the same client coming back.
	turns turns
}

func open(h sdk.Host) (sdk.Network, error) { return &network{host: h}, nil }

// maxWords and maxQuery bound what a search by words sends.
const (
	maxWords = 8
	maxQuery = 200
)

// Search asks every switched-on hub for files named with all the words, and reports each
// file the users of a hub answered with as one copy at that hub.
func (n *network) Search(ctx context.Context, q sdk.Query, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	words := strings.Fields(clean(q.Text, maxQuery))
	words = words[:min(len(words), maxWords)]
	if len(words) == 0 {
		return fmt.Errorf("%w: Direct Connect is asked by words, and was given none", sdk.ErrUnsupported)
	}
	hubs, err := n.hubs(out)
	if err != nil {
		return err
	}
	n.each(ctx, out, hubs, question{words: words}, share(q.Limit, len(hubs)))
	return ctx.Err()
}

// Locate asks every switched-on hub who has the file with the Tiger tree hash of f.
//
// Nothing is ever reported as gone or as not there. A hub knows nothing of files: it
// passes the question on, and a user who has the file may be logged out, at another hub,
// or slow. So a copy that is not found again stays as it was last seen, and a hub nobody
// answered at is said to have been asked, and no more (sdk.Unsure).
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	hubs, err := n.hubs(out)
	if err != nil {
		return err
	}
	tth := sdk.Name{Scheme: scheme, Value: f.Name(scheme)}.Base32()
	if !isTTH(tth) {
		return fmt.Errorf("%w: Direct Connect is asked by a file's Tiger tree hash, and was given none", sdk.ErrUnsupported)
	}
	n.each(ctx, out, hubs, question{tth: tth}, share(f.Limit, len(hubs)))
	return ctx.Err()
}

// Check logs in to every switched-on hub, traces who each says it is, and leaves. What a
// hub greets a newcomer with is not shown: see session.hears.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	hubs, err := n.hubs(out)
	if err != nil {
		return err
	}
	n.each(ctx, out, hubs, question{}, 0)
	return ctx.Err()
}

// hubs returns the rows that can be asked, and reports the others as failed. Without a row
// there is nobody to ask.
func (n *network) hubs(out sdk.Sink) ([]hub, error) {
	rows := n.host.Settings().Of(hubKind)
	if len(rows) == 0 {
		return nil, fmt.Errorf("%w: no hub is switched on; add one, or switch one on that you added", sdk.ErrNotReady)
	}
	var usable []hub
	for _, row := range rows {
		h, err := newHub(row)
		if err != nil {
			out.Failed(row.ID, fmt.Errorf("%w: %v", sdk.ErrNotReady, err))
			continue
		}
		usable = append(usable, h)
	}
	return usable, nil
}

// sideBySide is how many hubs one question asks, all at the same time. A conversation
// takes most of the time a question has, so a hub whose turn came after another's would
// not be asked to its end: there is no second round, and a row beyond these is told so.
const sideBySide = 16

// share is how many copies each of so many hubs may report, of the limit the core names
// for the whole question; 0 for as many as it has. The core says how many sightings it
// will use, and dividing them is the plugin's: every hub has the same share, so that a
// hub whose answers come later does not find the room used up, and the same question
// shows the same copies whichever hub was the faster. A hub that
// is not asked after all, or has less to show, leaves its share unused.
func share(limit, hubs int) int {
	if limit <= 0 || hubs == 0 {
		return 0
	}
	return max(limit/hubs, 1)
}

// each holds one conversation with every hub, all side by side, and waits for all of
// them. most is each hub's share of what the question may show.
func (n *network) each(ctx context.Context, out sdk.Sink, hubs []hub, q question, most int) {
	for _, h := range hubs[min(len(hubs), sideBySide):] {
		out.Failed(h.row.ID, fmt.Errorf("%s was not asked: strata asks at most %d hubs with one question; switch off a hub you can do without",
			h.addr, sideBySide))
	}
	hubs = hubs[:min(len(hubs), sideBySide)]
	// strata's id is made before anybody is spoken to, and only where an ADC hub needs it.
	var me identity
	if slices.ContainsFunc(hubs, func(h hub) bool { return h.proto == adc }) {
		var err error
		if me, err = n.identify(); err != nil {
			sdk.Tracef(out, "%v.", err)
			for _, h := range hubs {
				if h.proto == adc {
					out.Failed(h.row.ID, err)
				}
			}
			hubs = slices.DeleteFunc(hubs, func(h hub) bool { return h.proto == adc })
		}
	}
	var asking sync.WaitGroup
	for _, h := range hubs {
		asking.Go(func() {
			defer contain(out, h.row.ID)
			n.one(ctx, out, h, me, len(hubs), q, most)
		})
	}
	asking.Wait()
}

// one holds the conversation with one hub and reports what came of it: of the hub's
// copies the first most, which are those that most of its users answered with (gather).
func (n *network) one(ctx context.Context, out sdk.Sink, h hub, me identity, beside int, q question, most int) {
	release, err := n.turns.take(ctx, out, h.addr)
	if err != nil {
		return // the call ended while this hub was busy with another question of strata's
	}
	defer release()
	s, err := n.open(ctx, out, h, me, beside)
	if err != nil {
		out.Failed(h.row.ID, err)
		return
	}
	defer s.close()
	if !q.asked() {
		s.introduce()
		return
	}
	hits, err := s.ask(q)
	if err != nil {
		out.Failed(h.row.ID, err)
		return
	}
	copies := gather(hits)
	if len(copies) == 0 {
		sdk.Tracef(out, "< %s: no user answered within %s. That proves nothing: a hub keeps no list of files, and whoever has the file may be logged out",
			h.addr, gatherTime)
		sdk.Unsure(out, h.row.ID)
		return
	}
	users := map[string]bool{}
	for _, hit := range hits {
		users[hit.user] = true
	}
	files, reported := len(copies), "all reported"
	if most > 0 && files > most {
		reported = fmt.Sprintf("the first %d of them are reported: that is this hub's share of what one question shows", most)
		copies = copies[:most]
	}
	for _, c := range copies {
		out.Found(c.sighting(s))
	}
	sdk.Tracef(out, "< %s: %d %s answered with %d %s, the first after %s and the last after %s of the %s answers are gathered for; %s",
		h.addr, len(users), plural(len(users), "user", "users"), files, plural(files, "file", "files"),
		s.first.Round(100*time.Millisecond), s.last.Round(100*time.Millisecond), gatherTime, reported)
}

// introduce traces what a hub says of itself, for "Test it".
func (s *session) introduce() {
	if s.hub.proto == nmdc {
		s.nmdcGreeted()
	}
	var about []string
	if s.about.name != "" {
		about = append(about, fmt.Sprintf("it calls itself %q", s.about.name))
	}
	if s.about.topic != "" {
		about = append(about, fmt.Sprintf("describes itself as %q", s.about.topic))
	}
	if s.about.software != "" {
		about = append(about, fmt.Sprintf("names its software as %q", s.about.software))
	}
	if s.about.counted {
		about = append(about, fmt.Sprintf("has %d %s logged in, strata among them", s.about.users, plural(s.about.users, "user", "users")))
	}
	if len(about) == 0 {
		about = []string{"it does not say who it is"}
	}
	sdk.Tracef(s.out, "< %s: %s", s.hub.addr, strings.Join(about, ", "))
}

// copyAt is one file as the users of one hub answered with it: a Tiger tree hash at a
// size, how many different users answered with it, and what they call it.
type copyAt struct {
	tth   string
	size  int64
	users int
	name  string
}

// gather makes the answers of a hub's users into its copies: one for each hash and size,
// however many users have it. A copy is what a hub says, never one for each user: a
// user's nick, address and folders are not strata's to keep. Of the names users gave a
// file the most frequent is taken, and among those the first in the alphabet, so that the
// same answers give the same copy. The order is by users, then by name.
func gather(hits []hit) []copyAt {
	type file struct {
		tth  string
		size int64
	}
	users, names := map[file]map[string]bool{}, map[file]map[string]int{}
	for _, h := range hits {
		f := file{h.tth, h.size}
		if users[f] == nil {
			users[f], names[f] = map[string]bool{}, map[string]int{}
		}
		users[f][h.user] = true
		names[f][clean(h.name, 240)]++
	}
	copies := make([]copyAt, 0, len(users))
	for f, who := range users {
		c := copyAt{tth: f.tth, size: f.size, users: len(who)}
		best := 0
		for name, count := range names[f] {
			if count > best || (count == best && name < c.name) {
				c.name, best = name, count
			}
		}
		copies = append(copies, c)
	}
	slices.SortFunc(copies, func(a, b copyAt) int {
		return cmp.Or(cmp.Compare(b.users, a.users), cmp.Compare(a.name, b.name), cmp.Compare(a.tth, b.tth), cmp.Compare(a.size, b.size))
	})
	return copies
}

// sighting is the copy as it is reported. It states what the hub's users said. The name is
// addressed: the network finds a file by its Tiger tree hash and nothing else, and a
// program that fetches it checks every block against that hash.
func (c copyAt) sighting(s *session) sdk.Sighting {
	name, err := sdk.NameFromBase32(scheme, c.tth)
	if err != nil {
		name = sdk.Name{} // isTTH let nothing through that is no base32
	}
	holder := s.hub.addr
	if s.about.name != "" {
		holder = s.about.name + " (" + s.hub.addr + ")"
	}
	return sdk.Sighting{
		Source:  s.hub.row.ID,
		Locator: locator(c.tth, c.size),
		Title:   c.name,
		Size:    c.size,
		Holder:  "users of the hub " + holder,
		Copies:  c.users,
		Names:   []sdk.Name{name},
		Proof:   sdk.Addressed,
		Memo:    s.hub.url,
	}
}

// contain turns a fault while one hub is asked into that hub's failure. The core guards
// the goroutine it calls a plugin on, but not the ones a plugin starts, where a panic
// would take strata down with it.
func contain(out sdk.Sink, source string) {
	if fault := recover(); fault != nil {
		out.Failed(source, fmt.Errorf("the directconnect plugin broke while asking (%v): a fault in the plugin, not in what was asked", fault))
	}
}

// turns lets one conversation at a time be held with one hub, within one run of strata. A
// second login under the same nick or id is to a hub the same client coming back: some
// refuse it, and some hang up on the first, in the middle of its question.
type turns struct {
	mu   sync.Mutex
	busy map[string]chan struct{}
}

// take waits until nobody else speaks with the hub at addr, and returns what gives the
// turn back. It fails when ctx ends first.
func (t *turns) take(ctx context.Context, out sdk.Sink, addr string) (release func(), err error) {
	for said := false; ; {
		t.mu.Lock()
		others, taken := t.busy[addr]
		if !taken {
			mine := make(chan struct{})
			if t.busy == nil {
				t.busy = map[string]chan struct{}{}
			}
			t.busy[addr] = mine
			t.mu.Unlock()
			return func() {
				t.mu.Lock()
				delete(t.busy, addr)
				t.mu.Unlock()
				close(mine)
			}, nil
		}
		t.mu.Unlock()
		if !said {
			sdk.Tracef(out, "%s is asked once another question of strata's there has ended: it holds one conversation with a hub at a time.", addr)
			said = true
		}
		select {
		case <-others:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
