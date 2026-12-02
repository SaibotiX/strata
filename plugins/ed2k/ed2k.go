// Package ed2k is the strata network for eDonkey2000, the file sharing network of 2000.
//
// An eD2k server is an index: it knows which of the users logged in to it offer which file,
// by the file's eD2k hash, and it can be searched by words. strata only asks. It logs in
// as a client that cannot be reached, offers no file, listens nowhere, and never contacts
// a user or a server that a server names. One call is one session with each server row:
// log in, ask, leave.
//
// This file holds the manifest and what each kind of question does with a server's
// answers. server.go knows a row's address and the identity of a copy, session.go holds the
// conversation, answer.go reads what a server sends, wire.go the frames and tags.
package ed2k

import (
	"context"
	"fmt"
	"strconv"
	"sync"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the eD2k network.
var Plugin = sdk.Plugin{Manifest: manifest(), Open: open}

const (
	// serverKind is the one kind of source row: an eD2k server.
	serverKind = "server"
	// addressField holds the address of a server row.
	addressField = "address"
	// scheme is the name eD2k knows a file by, and the only one it can be asked by.
	scheme = "ed2k"
)

func manifest() sdk.Manifest {
	return sdk.Manifest{
		Contract: sdk.Contract,
		ID:       "ed2k",
		Version:  "0.1.0",
		Name:     "eDonkey2000",
		// The network was created in 2000.
		Born: 2000,
		Summary: "The file sharing network of eDonkey2000 and eMule: an index server knows which of the users " +
			"logged in to it offer which file, by the file's eD2k hash, and can be searched by words.",
		Exposure: "Every server that is switched on sees your internet address and the words or the eD2k hash " +
			"you ask for, unencrypted, so that anyone on the way can read them too; nobody else learns " +
			"anything, because strata offers no file and contacts no other user.",
		Search: true,
		Locate: []string{scheme},
		Sources: []sdk.SourceKind{{
			Kind: serverKind,
			Name: "eD2k server",
			Summary: "An index server of the eDonkey2000 network. strata names none: who runs a server is " +
				"seldom known, and lists of servers on web sites can name hostile ones, so add only a server " +
				"you have reason to trust. A server that is on is also asked in the background, when strata " +
				"checks your files again.",
			Fields: []sdk.Field{{
				Key: addressField, Label: "Address", Kind: sdk.Text, Required: true,
				Help: "The server's address with its port, like 203.0.113.5:4661.",
			}},
			// No default rows, and not for want of servers that answer.
			// Who runs a server is unknown, none publishes terms, and most of what
			// such a server indexes is not its users' to pass on: a row here would be
			// strata's word for a server it knows nothing about.
		}},
		NeedsSource: true,
		// Only the servers the user sees in the settings. A server names other servers and
		// its users; none of them is ever contacted.
		Reach: []string{"setting:" + serverKind + "." + addressField},
		// A client of this network logs in once and stays for hours; strata logs in for
		// every question and leaves. Six surveys an hour is a login every ten minutes at
		// each server, the pace of a client that reconnects. Unattended, because asking a
		// server while nobody watches is what every client of the network does for its
		// downloads, and the servers asked are those the user switched on or added.
		Pace: sdk.Pace{PerHour: 6, Unattended: true},
	}
}

// network is eD2k, switched on. It holds no connection and no state: every session begins
// and ends inside one call.
type network struct {
	sdk.Unsupported // no hand-off: a locator is the link every eD2k client opens
	host            sdk.Host
}

func open(h sdk.Host) (sdk.Network, error) { return &network{host: h}, nil }

// Search asks every switched-on server for words and reports the files of the one answer
// each gives. A server says whether it has more than it sent; more is not asked for.
//
// A file is a copy while a user offers it. A server can list a file it remembers with no
// user offering it now (some server software does): that is no copy, and not reported.
func (n *network) Search(ctx context.Context, q sdk.Query, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	words := oneLine(q.Text)
	if words == "" {
		return fmt.Errorf("%w: eD2k is asked by words, and was given none", sdk.ErrUnsupported)
	}
	servers, err := n.servers(out)
	if err != nil {
		return err
	}
	room := &quota{left: q.Limit, bounded: q.Limit > 0}
	each(servers, out, func(s server) {
		ses, err := n.login(ctx, out, s, false)
		if err != nil {
			out.Failed(s.row.ID, err)
			return
		}
		defer ses.close()
		sdk.Tracef(out, "> %s: search for %s", s.addr, strconv.Quote(words))
		entries, more, err := ses.search(words)
		if err != nil {
			out.Failed(s.row.ID, err)
			return
		}
		reported, unoffered, sizeless, seen := 0, 0, 0, map[string]bool{}
		for _, e := range entries {
			switch {
			case e.size == 0:
				sizeless++ // no file, and nothing a link could name
				continue
			case !e.offered():
				unoffered++
				continue
			}
			if seen[locator(e.hash, e.size)] || !room.take() {
				continue
			}
			seen[locator(e.hash, e.size)] = true
			out.Found(e.sighting(s, byWords))
			reported++
		}
		said := fmt.Sprintf("%d %s, %d reported", len(entries), plural(len(entries), "file", "files"), reported)
		if unoffered > 0 {
			said += fmt.Sprintf("; %d that no user offers now %s not", unoffered, plural(unoffered, "is", "are"))
		}
		if sizeless > 0 {
			said += fmt.Sprintf("; %d without a size %s not", sizeless, plural(sizeless, "is", "are"))
		}
		if more {
			said += "; it has more, which strata does not ask for"
		}
		sdk.Tracef(out, "< %s: %s", s.addr, said)
	})
	return ctx.Err()
}

// Locate asks every switched-on server which file it knows under the eD2k hash of f, and
// under the hash of every copy its row reported before.
//
// The question is a search for the words "ed2k::<hash>", the form eD2k clients send when a
// user pastes a hash. The answer lists the file with its name, its size and the number of
// users who offer it. The protocol's own question, "get sources", is not used: a server
// answers it with the users the asking client could connect to, and to a client that cannot
// be reached that is a part of them or none, where a search by hash lists them all.
//
// An answer without the file is the server's "no" only if the server is known to understand
// the question: it lists the hash in this answer (with no user, or at another size), or it
// answered the same question with this copy before, which the copy's memo records. A server
// that reads "ed2k::<hash>" as two plain words would find nothing either.
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	servers, err := n.servers(out)
	if err != nil {
		return err
	}
	plan, left := questions(servers, f)
	if left > 0 {
		sdk.Tracef(out, "%d known %s not re-checked: the server that reported %s is switched off, gone, or has a new address.",
			left, plural(left, "copy is", "copies are"), plural(left, "it", "them"))
	}
	if len(servers) > 0 && len(plan) == 0 {
		return fmt.Errorf("%w: eD2k is asked by a file's eD2k hash, and was given none", sdk.ErrUnsupported)
	}
	room := &quota{left: f.Limit, bounded: f.Limit > 0}
	each(plan, out, func(q question) { n.locate(ctx, out, q, room) })
	return ctx.Err()
}

// locate puts the questions of one server in one session and reports its answers.
func (n *network) locate(ctx context.Context, out sdk.Sink, q question, room *quota) {
	s := q.server
	ses, err := n.login(ctx, out, s, false)
	if err != nil {
		out.Failed(s.row.ID, err)
		return
	}
	defer ses.close()
	found, proof, gone := false, true, false
	for _, hash := range q.hashes {
		if ctx.Err() != nil {
			return // cut short: the server stays unasked, which is not its failure
		}
		sdk.Tracef(out, "> %s: search for the hash, as the words %q", s.addr, "ed2k::"+hash)
		entries, _, err := ses.search("ed2k::" + hash)
		if err != nil {
			out.Failed(s.row.ID, err)
			return // it could not be asked: it is not asked about its other copies either
		}
		// understood: the answer names the hash, so the server read the words as a hash.
		understood, there := false, map[string]bool{}
		for _, e := range entries {
			if e.hash != hash {
				continue // not what was asked for
			}
			understood = true
			switch {
			case e.size == 0:
				sdk.Tracef(out, "< %s: it knows the file as %s, without a size: nothing a link could name", s.addr, strconv.Quote(e.name))
				continue
			case !e.offered():
				sdk.Tracef(out, "< %s: it knows the file as %s, and no user offers it now", s.addr, strconv.Quote(e.name))
				continue
			}
			sdk.Tracef(out, "< %s: %s, %d bytes, %s", s.addr, strconv.Quote(e.name), e.size, e.offer())
			// The copy is there whether or not the limit leaves room to report it: what is
			// not reported for want of room is not gone.
			if l := locator(e.hash, e.size); !there[l] {
				there[l], found = true, true
				if room.take() {
					out.Found(e.sighting(s, byHash))
				}
			}
		}
		believed := understood
		for _, k := range q.known[hash] {
			believed = believed || k.proven
		}
		if len(there) == 0 && !understood {
			note := ""
			if !believed {
				note = "; that is no proof, because this server has not yet answered a question by hash with a file"
			}
			sdk.Tracef(out, "< %s: no file under this hash%s", s.addr, note)
		}
		for _, k := range q.known[hash] {
			if !there[k.locator] && (understood || k.proven) {
				out.Gone(s.row.ID, k.locator)
				gone = true
			}
		}
		proof = proof && believed
	}
	switch {
	case found:
	case proof:
		out.Nothing(s.row.ID)
	case !gone:
		// It answered every question, with no file and with nothing that proves it
		// understood: no copy and no "no".
		sdk.Unsure(out, s.row.ID)
	}
}

// Check logs in to every switched-on server and traces what each says of itself.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	servers, err := n.servers(out)
	if err != nil {
		return err
	}
	each(servers, out, func(s server) {
		ses, err := n.login(ctx, out, s, true)
		if err != nil {
			out.Failed(s.row.ID, err)
			return
		}
		defer ses.close()
		ses.identify()
	})
	return ctx.Err()
}

// offered says whether a user offers the file of an entry. An entry without a count of
// users is taken as offered: the server lists it and says no more.
func (e entry) offered() bool { return !e.counted || e.sources > 0 }

// offer says for the trace how many users offer an entry.
func (e entry) offer() string {
	if !e.counted {
		return "without a count of the users who offer it"
	}
	return fmt.Sprintf("offered by %d of its users", e.sources)
}

// sighting is the copy an entry of a server's answer stands for. It states what the server
// said. The name is addressed: the server finds a file by its hash and nothing else.
func (e entry) sighting(s server, question string) sdk.Sighting {
	return sdk.Sighting{
		Source:  s.row.ID,
		Locator: locator(e.hash, e.size),
		Title:   e.name,
		Size:    e.size,
		Copies:  e.sources,
		Names:   []sdk.Name{{Scheme: scheme, Value: e.hash}},
		Proof:   sdk.Addressed,
		Memo:    memo(s.addr, question),
	}
}

// servers returns the rows whose address can be asked, and reports the others as failed.
// Without a row there is nobody to ask.
func (n *network) servers(out sdk.Sink) ([]server, error) {
	rows := n.host.Settings().Of(serverKind)
	if len(rows) == 0 {
		return nil, fmt.Errorf("%w: no eD2k server is switched on; add one, or switch one on that you added", sdk.ErrNotReady)
	}
	var usable []server
	for _, row := range rows {
		s, err := newServer(row)
		if err != nil {
			out.Failed(row.ID, fmt.Errorf("%w: %v", sdk.ErrNotReady, err))
			continue
		}
		usable = append(usable, s)
	}
	return usable, nil
}

// sideBySide is how many servers are asked at the same time.
const sideBySide = 8

// each runs do for every item of a plan, a few at a time, and waits for all of them. Each
// item is one server, asked on a goroutine of its own.
func each[T interface{ source() string }](plan []T, out sdk.Sink, do func(T)) {
	var asking sync.WaitGroup
	side := make(chan struct{}, sideBySide)
	for _, item := range plan {
		asking.Go(func() {
			defer contain(out, item.source())
			side <- struct{}{}
			defer func() { <-side }()
			do(item)
		})
	}
	asking.Wait()
}

func (s server) source() string   { return s.row.ID }
func (q question) source() string { return q.server.row.ID }

// contain turns a fault while one server is asked into that server's failure. The core
// guards the goroutine it calls a plugin on, but not the ones a plugin starts, where a
// panic would take strata down with it.
func contain(out sdk.Sink, source string) {
	if fault := recover(); fault != nil {
		out.Failed(source, fmt.Errorf("the ed2k plugin broke while asking (%v): a fault in the plugin, not in what was asked", fault))
	}
}

// quota hands out the sightings a question may report, over all servers together.
type quota struct {
	mu      sync.Mutex
	left    int
	bounded bool
}

func (q *quota) take() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.bounded {
		return true
	}
	if q.left == 0 {
		return false
	}
	q.left--
	return true
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
