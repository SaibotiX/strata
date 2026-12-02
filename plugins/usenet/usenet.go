// Package usenet is the strata network for Usenet: the news servers the user has an account
// with, and the Newznab indexers that make Usenet searchable.
//
// NNTP finds an article by its Message-ID and knows nothing of hashes, so the plugin works
// from posts: one file as it was posted, a set of articles (post.go). A post strata knows,
// or a link the user supplied, is re-checked on every server with STAT (locate.go). New
// posts are found in the newest headers of the groups the user names (discover.go), or as
// releases an indexer lists (newznab.go). What a post asserts about its bytes is read from
// one small article (proof.go): the yEnc header and trailer (yenc.go) and the PAR2 file
// description (par2.go). What must last beyond one call is kept through the host (kept.go).
// This file holds the manifest, the bounds and the turn-taking of one network.
package usenet

import (
	"context"
	"fmt"
	"sync"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the Usenet network.
var Plugin = sdk.Plugin{Manifest: manifest(), Open: open}

// The kinds of source row and the defaults of their fields. readSetup applies the same
// defaults to a row whose value is missing.
const (
	kindServer  = "server"
	kindIndexer = "indexer"
	defaultPort = "563" // NNTP over TLS (RFC 8143)
)

func manifest() sdk.Manifest {
	return sdk.Manifest{
		Contract: 1,
		ID:       "usenet",
		Version:  "0.1.0",
		Name:     "Usenet",
		Born:     1980,
		Summary: "Usenet newsgroups: with a news server alone strata re-checks the posts it knows and " +
			"looks through the newest posts of the groups you name; an indexer adds search by words " +
			"across all groups.",
		Exposure: "Each news server sees which articles and groups you ask about, under your account; " +
			"each indexer sees your search words and file names, under your API key.",
		Search: true,
		Locate: []string{sdk.Label},
		Leads:  []string{"news", "nntp"},
		Settings: []sdk.Field{{
			Key: "groups", Label: "Newsgroups", Kind: sdk.Text,
			Help: "Groups to look through for new posts, separated by commas; strata reads only their newest headers.",
		}},
		Sources: []sdk.SourceKind{{
			Kind: kindServer, Name: "News server", Required: true,
			Summary: "A Usenet provider you have an account with: it holds the posts and says whether they are still " +
				"there. A server that is on is also asked in the background, when strata checks your files again.",
			Fields: []sdk.Field{
				{Key: "host", Label: "Server", Kind: sdk.Text, Required: true,
					Help: "The address your provider gave you, like news.example.com."},
				{Key: "port", Label: "Port", Kind: sdk.Number, Default: defaultPort,
					Help: "563 for an encrypted connection; on 119 strata switches to encryption after connecting."},
				{Key: "encrypted", Label: "Encrypted", Kind: sdk.Toggle, Default: "true",
					Help: "Leave on unless your provider offers no encryption: without it your password can be read on the way."},
				{Key: "user", Label: "User name", Kind: sdk.Text,
					Help: "Leave empty if the server asks for no login."},
				{Key: "password", Label: "Password", Kind: sdk.Secret},
			},
		}, {
			Kind: kindIndexer, Name: "Indexer",
			Summary: "A Newznab-compatible site that makes Usenet searchable by words: it knows names, not bytes. " +
				"An indexer that is on is also searched in the background, once for each file strata checks " +
				"again: each search is one of the requests your account there is allowed in a day.",
			Fields: []sdk.Field{
				{Key: "url", Label: "Address", Kind: sdk.Text, Required: true,
					Help: "The indexer's web address, like https://indexer.example."},
				{Key: "key", Label: "API key", Kind: sdk.Secret,
					Help: "You find it in your profile on the indexer's site."},
			},
		}},
		Reach: []string{"setting:" + kindServer + ".host", "setting:" + kindIndexer + ".url"},
		// One survey costs each server a login and a few status lines, and each indexer
		// one search out of what its account is allowed in 24 hours. How much that is an
		// indexer tells its members alone; the specification's own examples are 100 and
		// 500 (the Newznab API documentation, USER and SEARCH), and the account is shared with
		// the user's other programs. Four surveys an hour are 96 searches a day at most,
		// which only catching up after strata was off comes near: a file is checked
		// again every seven days.
		Pace: sdk.Pace{PerHour: 4, Unattended: true},
	}
}

// Bounds on what one question may cost the user's accounts and strata's memory.
const (
	defaultLimit    = 50 // sightings reported when the core names no limit
	maxPosts        = 40 // known posts re-checked in one survey
	maxGroups       = 8  // newsgroups looked through
	connectionLimit = 2  // connections strata holds to one server at a time
)

// network is Usenet, switched on. Connections live only inside one call: a provider counts
// them per account, so each call opens at most one to each server and says QUIT at its end.
//
// Its variables are turn-taking between the calls of one run of strata and remember
// nothing: what a later call or a later run needs is kept through the host (kept.go).
// Built as a file the plugin is opened anew for every call, and each call has every turn.
type network struct {
	host sdk.Host

	mu    sync.Mutex
	slots map[string]chan struct{} // server address -> its connectionLimit slots
	turns map[string]chan struct{} // key of a header listing -> held by the call that brings it up to date

	keeping sync.Mutex // held while a kept value is loaded, changed and stored
}

func open(h sdk.Host) (sdk.Network, error) {
	return &network{host: h, slots: map[string]chan struct{}{}, turns: map[string]chan struct{}{}}, nil
}

// Close has nothing to release: no connection outlives the call that opened it.
func (n *network) Close() error { return nil }

// contain turns a fault in a goroutine the plugin started into the failure of the source
// that was being asked. The core guards the goroutine it calls a plugin on, not these; a
// panic in one of them would take strata down.
func contain(out sdk.Sink, source string) {
	if recovered := recover(); recovered != nil {
		out.Failed(source, broken(recovered))
	}
}

func broken(recovered any) error {
	return fmt.Errorf("the usenet plugin broke while asking (%v): a fault in the plugin, not in what was asked", recovered)
}

// dial opens a conversation with a server once one of its slots is free. The slot is given
// back when the session closes.
func (n *network) dial(ctx context.Context, srv server, out sdk.Sink) (*session, error) {
	n.mu.Lock()
	slot := n.slots[srv.addr()]
	if slot == nil {
		slot = make(chan struct{}, connectionLimit)
		n.slots[srv.addr()] = slot
	}
	n.mu.Unlock()
	select {
	case slot <- struct{}{}:
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
	var s *session
	defer func() {
		if s == nil { // no conversation came of it, by an error or by a fault
			<-slot
		}
	}()
	opened, err := connect(ctx, n.host, srv, out)
	if err != nil {
		return nil, err
	}
	opened.release = func() { <-slot }
	s = opened
	return s, nil
}
