package usenet

// Search by words. NNTP has none, so there are two ways and they differ a lot:
//
//   - an indexer searches the names of releases across all of Usenet (newznab.go);
//   - without one, strata looks through the subjects of the newest headers of the groups
//     the user names, on one server (discover.go). That finds what was posted there
//     lately and nothing else.
//
// With neither an indexer nor a group there is nothing to search with, and Search says so.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/SaibotiX/strata/sdk"
)

func (n *network) Search(ctx context.Context, q sdk.Query, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	text := strings.TrimSpace(q.Text)
	if text == "" {
		return errors.New("there are no words to search for")
	}
	set := readSetup(n.host.Settings())
	if set.rows == 0 {
		return fmt.Errorf("%w: add a news server to ask Usenet", sdk.ErrNotReady)
	}
	set.report(out)
	if len(set.indexers) == 0 && len(set.groups) == 0 {
		return fmt.Errorf("%w: a news server alone cannot be searched by words; add an indexer, or name newsgroups to look through",
			sdk.ErrNotReady)
	}
	limit := q.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	sources := len(set.indexers)
	if len(set.groups) > 0 && len(set.servers) > 0 {
		sources++
	}
	share := max(1, limit/max(1, sources))

	var asking sync.WaitGroup
	for _, x := range set.indexers {
		asking.Go(func() {
			defer contain(out, x.id)
			releases, err := n.search(ctx, x, out, text)
			if err != nil {
				out.Failed(x.id, err)
				return
			}
			for i, r := range releases {
				if i == share {
					break
				}
				out.Found(r.sighting(x))
			}
		})
	}
	if len(set.groups) > 0 {
		asking.Go(func() {
			for _, srv := range set.servers {
				if ctx.Err() != nil || n.browse(ctx, srv, set.groups, text, share, out) {
					break
				}
			}
		})
	}
	asking.Wait()
	return ctx.Err()
}

// browse looks through the named groups on one server and reports the posts whose subject
// has every word, as that server lists them; whether other servers hold them too is a
// question for Locate. It returns false when the server could not be asked or has none of
// the groups: then the next server is tried.
func (n *network) browse(ctx context.Context, srv server, groups []string, text string, share int, out sdk.Sink) (done bool) {
	defer contain(out, srv.id)
	s, err := n.dial(ctx, srv, out)
	if err != nil {
		out.Failed(srv.id, err)
		return false
	}
	defer s.quit()
	posts, carried, err := n.discover(s, groups, matching(text))
	var late cut
	switch {
	case errors.As(err, &late) && late.done > 0: // its time ran out: what it got through counts
		sdk.Tracef(out, "%s was %s: %v", srv.name, late.looked(), err)
	case err != nil:
		out.Failed(srv.id, err)
		return false
	}
	for i, p := range posts {
		if i == share {
			break
		}
		out.Found(p.sighting(srv, n.host.Now()))
	}
	return carried
}
