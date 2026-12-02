// Package bluesky is the strata network for Bluesky and the other services of the AT
// Protocol.
//
// There each account keeps its files, "blobs", at the account's own server, and a blob is
// named by a content id that is the file's SHA-256 in another dress. A blob can be asked for
// only together with its account: nothing looks across accounts. So strata asks the
// accounts the user names as rows whether they hold a file, and checks the at: links the
// user gives, each the address of a record that names its blobs. Nothing is fetched: the
// server is asked whether, with HEAD.
//
// This file holds the manifest, the plan of one call and its reporting; account.go finds an
// account and its server; blob.go puts the question about a blob; record.go reads links and
// records; cid.go turns a SHA-256 into a blob's id and names a copy; fetch.go sends one
// request and keeps a call within its bounds.
package bluesky

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the Bluesky network.
var Plugin = sdk.Plugin{Manifest: manifest(), Open: open}

const (
	// accountKind is the one kind of source row: an account.
	accountKind = "account"
	// accountField holds the handle or the id of an account row.
	accountField = "account"
	// scheme is the name of the passport that a blob's id is made from.
	scheme = "sha256"
)

func manifest() sdk.Manifest {
	return sdk.Manifest{
		Contract: 1,
		ID:       "bluesky",
		Version:  "0.1.0",
		Name:     "Bluesky",
		Born:     born.Year(),
		Summary: "A social network on the AT Protocol, where every account keeps its pictures, videos and other " +
			"files at a server of its choice: strata asks the accounts you name whether they hold a file, and " +
			"checks the at: links you give to posts and other records, without fetching anything.",
		Exposure: "The server of each account you name, or that a link names, sees your internet address, the account " +
			"and the SHA-256 of the file you ask about, and for a link the record; plc.directory, where accounts " +
			"are looked up, sees the address and the account; whoever answers name lookups for this computer sees " +
			"each handle, and the host a handle is named after sees your address where no text record names the " +
			"account; the file's name and content are never sent.",
		Locate: []string{scheme},
		Leads:  []string{"at"},
		Sources: []sdk.SourceKind{{
			Kind: accountKind,
			Name: "Bluesky account",
			Summary: "An account whose files strata asks about: its own server says whether the account holds a file. " +
				"An account that is on is also asked in the background, when strata checks your files again.",
			Fields: []sdk.Field{{
				Key: accountField, Label: "Account", Kind: sdk.Text, Required: true,
				Help: "The account's handle, like name.bsky.social or example.org, or its id (did:plc:…).",
			}},
			// No row ships: whose files are asked about is the user's to say.
		}},
		// The servers are not known before an account is looked up, and an account names
		// its own: any public host, but on the port of https alone, where the protocol
		// lives. The directory of accounts is named because every survey asks it. A handle
		// is published as a text record under the label "_atproto", or at its own host.
		Reach: []string{directory + ":443", "public:443", "txt:" + recordLabel},
		// One survey costs an account's server two or three requests without a body, and the
		// directory one. The servers of Bluesky state their limit for an address in
		// every answer; the directory states "reasonable rate-limits"
		// and no number. Unattended, because every account asked is one the
		// user named, in a row or a link, and the row's summary says so.
		Pace: sdk.Pace{PerHour: 30, Unattended: true},
	}
}

// network is Bluesky, switched on. It holds no connection: every request is the Host's.
type network struct {
	sdk.Unsupported // no search (the protocol has none), no hand-off (nothing takes one)
	host            sdk.Host
}

func open(h sdk.Host) (sdk.Network, error) {
	return &network{host: h}, nil
}

// row is an account row whose account could be read.
type row struct {
	source  sdk.Source
	account ref
}

// rows returns the switched-on rows that can be asked, and reports the others as failed.
func (n *network) rows(out sdk.Sink) (usable []row, refused bool) {
	for _, source := range n.host.Settings().Of(accountKind) {
		account, err := readAccount(source.Values[accountField])
		if err != nil {
			out.Failed(source.ID, fmt.Errorf("%w: the account of this row cannot be read: %v", sdk.ErrNotReady, err))
			refused = true
			continue
		}
		usable = append(usable, row{source: source, account: account})
	}
	return usable, refused
}

// memo is what a copy carries from one survey to the next. The locator of a blob names
// the account and not the server (cid.go), so the memo names the server that showed the
// copy; a link's locator is the link, so its memo names the blob that was found there.
type memo struct {
	Server string `json:"server"`
	CID    string `json:"cid,omitempty"`
}

func (m memo) String() string {
	raw, _ := json.Marshal(m)
	return string(raw)
}

// readMemo reads a memo, which comes back from outside the plugin: what it holds is used
// only if it is written as the plugin writes it.
func readMemo(text string) (m memo, ok bool) {
	if json.Unmarshal([]byte(text), &m) != nil || !isPublicName(m.Server) {
		return memo{}, false
	}
	if _, blob := digestOf(m.CID); m.CID != "" && !blob {
		return memo{}, false
	}
	return m, true
}

// task is what one goroutine of a call does: one row or one link.
type task struct {
	source string // the row; "" for a link
	about  string // for a link: the link, to name it in a failure
	do     func()
}

// Locate asks every switched-on account whether it holds the bytes of f, and checks every
// at: link in f.Known.
//
// An account is asked by the file's SHA-256, written as a blob's id, and by the id of each
// copy the row reported before. A copy belongs to its row and to the account it was seen
// at: copies of a row that is off, gone or names another account now are left alone.
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s := n.begin(ctx, out)
	want, _ := cidOf(f.Name(scheme)) // "" where the file was given no SHA-256
	rows, refused := n.rows(out)

	var plan []task
	claimed := map[string]bool{} // the rows that are asked: their known copies are theirs to judge
	for _, r := range rows {
		var known []sdk.Sighting
		for _, k := range f.Known {
			if k.Source == r.source.ID {
				known = append(known, k)
			}
		}
		claimed[r.source.ID] = true
		if want == "" && len(known) == 0 {
			continue
		}
		plan = append(plan, task{source: r.source.ID, do: func() { s.askAccount(r, want, known) }})
	}
	left, links := 0, map[string]bool{}
	for _, k := range f.Known {
		switch {
		case k.Source != "":
			if !claimed[k.Source] {
				left++
			}
		case !links[k.Locator]:
			links[k.Locator] = true
			link, err := readLink(k.Locator)
			if err != nil {
				out.Failed("", fmt.Errorf("the link %s cannot be checked: %v", shownLink(k.Locator), err))
				refused = true
				continue
			}
			had, cid := false, want
			if m, ok := readMemo(k.Memo); ok && m.CID != "" {
				had = true // the link led to a copy before
				if cid == "" {
					cid = m.CID
				}
			}
			if cid == "" {
				out.Failed("", fmt.Errorf("the link %s cannot be checked: strata was not given the file's SHA-256 to look for", shownLink(k.Locator)))
				refused = true
				continue
			}
			plan = append(plan, task{about: k.Locator, do: func() { s.askLink(k.Locator, link, cid, had) }})
		}
	}
	if left > 0 {
		sdk.Tracef(out, "%d known %s not re-checked: the row that reported %s is switched off or gone.",
			left, plural(left, "copy is", "copies are"), plural(left, "it", "them"))
	}
	if len(plan) == 0 && !refused {
		if len(rows) == 0 {
			return fmt.Errorf("%w: no Bluesky account is named, and the file has no at: link to check", sdk.ErrNotReady)
		}
		return fmt.Errorf("%w: a Bluesky account is asked by a file's SHA-256, and strata was given none", sdk.ErrUnsupported)
	}
	s.each(plan)
	return ctx.Err()
}

// askAccount asks one row's account about the file and about the copies the row showed.
func (s *survey) askAccount(r row, want string, known []sdk.Sighting) {
	fail := func(err error) { s.out.Failed(r.source.ID, err) }
	a, err := s.resolve(r.account)
	if err != nil {
		// An id that was revoked is an account that is no more: what the row showed at
		// it is gone with it. That is no word about the file, so the row fails too.
		if revoked, is := errors.AsType[revokedError](err); is {
			for _, k := range known {
				if did, _, ok := readLocator(k.Locator); ok && did == revoked.did {
					s.out.Gone(r.source.ID, k.Locator)
				}
			}
		}
		fail(err)
		return
	}
	// What is asked: the file's id first, then the ids of the copies seen at this account.
	asked := []string{}
	if want != "" {
		asked = append(asked, want)
	}
	seen := map[string]sdk.Sighting{} // by blob id: the copies this row showed at this account
	elsewhere := 0
	for _, k := range known {
		did, cid, ok := readLocator(k.Locator)
		if !ok || did != a.did {
			elsewhere++
			continue
		}
		if _, twice := seen[cid]; !twice && cid != want {
			asked = append(asked, cid)
		}
		seen[cid] = k
	}
	if elsewhere > 0 {
		sdk.Tracef(s.out, "%d known %s of this row not re-checked: the row named another account when it showed %s.",
			elsewhere, plural(elsewhere, "copy", "copies"), plural(elsewhere, "it", "them"))
	}
	found := false
	for _, cid := range asked {
		got, err := s.askBlob(a, cid)
		if err != nil {
			fail(err)
			return // it could not be asked: it is not asked about its other copies either
		}
		before, was := seen[cid]
		switch got.verdict {
		case inactive:
			// The server shows nothing of the account: every copy seen there is gone from
			// view. That is no word about the file, so the row fails and says why.
			for cid := range seen {
				s.out.Gone(r.source.ID, locator(a.did, cid))
			}
			fail(stateError(a, got.state))
			return
		case absent:
			if was {
				s.out.Gone(r.source.ID, before.Locator)
			}
		case there:
			found = true
			s.moved(a, before)
			digest, _ := digestOf(cid)
			s.out.Found(sdk.Sighting{
				Source:  r.source.ID,
				Locator: locator(a.did, cid),
				Address: a.xrpc(getBlob, "did="+a.did+"&cid="+cid),
				Size:    got.size,
				Holder:  holder(a, got),
				Copies:  1,
				Names:   []sdk.Name{{Scheme: scheme, Value: digest}},
				Proof:   sdk.Addressed,
				Memo:    memo{Server: a.server}.String(),
			})
		}
	}
	if !found && want != "" {
		s.out.Nothing(r.source.ID)
	}
}

// askLink checks one at: link: does its record name the blob cid, and does the account's
// server have that blob? had says that the link led to a copy before.
func (s *survey) askLink(text string, l recordLink, cid string, had bool) {
	fail := func(err error) { s.out.Failed("", fmt.Errorf("the link %s: %w", shownLink(text), err)) }
	hidden := func(a account, state string) {
		if had {
			s.out.Gone("", text)
		}
		fail(stateError(a, state))
	}
	a, err := s.resolve(l.account)
	if err != nil {
		if _, revoked := errors.AsType[revokedError](err); revoked && had {
			s.out.Gone("", text) // the account is no more, and the copy the link led to with it
		}
		fail(err)
		return
	}
	answer, err := s.recordOnce(a, l)
	switch {
	case err != nil:
		fail(err)
		return
	case answer.missing:
		s.out.Gone("", text) // a link is asked about until it is taken back: its "no", again
		return
	case answer.refused != nil:
		if state := s.stateOf(a); state != "" {
			hidden(a, state)
		} else {
			fail(answer.refused)
		}
		return
	}
	stated, names := answer.record.blobs[cid]
	if !names {
		sdk.Tracef(s.out, "< %s: 200, the record names %s, and not this one", a.server, files(answer.record.count()))
		s.out.Gone("", text)
		return
	}
	sdk.Tracef(s.out, "< %s: 200, the record names %s, this file among them", a.server, files(answer.record.count()))
	got, err := s.askBlob(a, cid)
	if err != nil {
		fail(err)
		return
	}
	switch got.verdict {
	case inactive:
		hidden(a, got.state)
	case absent:
		sdk.Tracef(s.out, "The record names the file, but %s no longer has it.", a.server)
		s.out.Gone("", text)
	case there:
		if got.size == 0 {
			got.size = stated // the server gave none: what the record states
		}
		digest, _ := digestOf(cid)
		s.out.Found(sdk.Sighting{
			Locator: text,
			Address: a.xrpc(getBlob, "did="+a.did+"&cid="+cid),
			Size:    got.size,
			Born:    answer.record.created,
			Holder:  holder(a, got),
			Copies:  1,
			Names:   []sdk.Name{{Scheme: scheme, Value: digest}},
			Proof:   sdk.Addressed,
			Memo:    memo{Server: a.server, CID: cid}.String(),
		})
	}
}

// moved says in the conversation that an account's files are at another server than the
// one that showed a copy before. The copy is the account's and goes with it.
func (s *survey) moved(a account, before sdk.Sighting) {
	if m, ok := readMemo(before.Memo); ok && m.Server != a.server {
		sdk.Tracef(s.out, "The account %s has moved from %s to %s since strata saw this copy.", a.shown, m.Server, a.server)
	}
}

// holder says who holds a copy, for people: the account, and the server that keeps it.
func holder(a account, got blobAnswer) string {
	said := a.shown + " at " + a.server
	if got.store != "" {
		said += " (kept at " + got.store + ")"
	}
	return said
}

// Check finds every switched-on account and asks its server for a blob nobody holds. A
// server of the AT Protocol says no; one that says yes says it to everything. Links are
// not checked here: each is asked when its file is.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rows, refused := n.rows(out)
	if len(rows) == 0 && !refused {
		out.Trace("No Bluesky account is named, so there is nothing to test. Links you give for a file are " +
			"checked as they are given, at the server of the account each names.")
		return nil
	}
	s := n.begin(ctx, out)
	var plan []task
	for _, r := range rows {
		plan = append(plan, task{source: r.source.ID, do: func() {
			a, err := s.resolve(r.account)
			if err != nil {
				out.Failed(r.source.ID, err)
				return
			}
			got, err := s.askBlob(a, nobody)
			switch {
			case err != nil:
				out.Failed(r.source.ID, err)
			case got.verdict == inactive:
				out.Failed(r.source.ID, stateError(a, got.state))
			case got.verdict == there:
				out.Failed(r.source.ID, fmt.Errorf("%s says the account %s has a blob that nobody can have: it says yes to "+
					"everything and is no server of the AT Protocol, or something in front of it answers in its place", a.server, a.shown))
			default:
				sdk.Tracef(out, "%s can be asked: its server, %s, says no to a blob nobody holds.", a.shown, a.server)
			}
		}})
	}
	s.each(plan)
	return ctx.Err()
}

// sideBySide is how many rows and links are asked at the same time.
const sideBySide = 8

// each runs the tasks of a call, a few at a time, and waits for all of them, linked and as
// a file. The call's time bounds how many are begun (askUntil).
func (s *survey) each(plan []task) {
	var asking sync.WaitGroup
	side := make(chan struct{}, sideBySide)
	for _, t := range plan {
		asking.Go(func() {
			defer s.contain(t)
			side <- struct{}{}
			defer func() { <-side }()
			switch {
			case s.ctx.Err() != nil: // cut short: it stays unasked, which is not its failure
			case s.late():
				s.fail(t, errOutOfTime)
			default:
				t.do()
			}
		})
	}
	asking.Wait()
}

// fail reports that a task could not be done.
func (s *survey) fail(t task, err error) {
	if t.source == "" {
		err = fmt.Errorf("the link %s: %w", shownLink(t.about), err)
	}
	s.out.Failed(t.source, err)
}

// contain turns a fault while one row or link is asked into its failure. The core guards
// the goroutine it calls a plugin on, but not the ones a plugin starts, where a panic would
// take strata down with it.
func (s *survey) contain(t task) {
	if fault := recover(); fault != nil {
		s.fail(t, fmt.Errorf("the bluesky plugin broke while asking (%v): a fault in the plugin, not in what was asked", fault))
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// files says how many files a record names.
func files(n int) string {
	switch n {
	case 0:
		return "no file"
	case 1:
		return "one file"
	}
	return fmt.Sprintf("%d files", n)
}
