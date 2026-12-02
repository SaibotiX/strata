package usenet

// Check: do the settings and logins work? Every server is connected to and logged in, and
// asked whether it carries the newsgroups the user named. Every indexer is asked what it
// offers and then for one release, because only a question that needs the key shows that
// the key is accepted: t=caps answers without one. An indexer that asked to be left alone
// is not asked before its time (newznab.go, call): its row then says for how much longer.

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/SaibotiX/strata/sdk"
)

func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	set := readSetup(n.host.Settings())
	if set.rows == 0 {
		return fmt.Errorf("%w: add a news server to ask Usenet", sdk.ErrNotReady)
	}
	set.report(out)

	var (
		checking sync.WaitGroup
		mu       sync.Mutex
		answered int                 // servers that could be asked about groups
		carried  = map[string]bool{} // groups at least one of them has
	)
	for _, srv := range set.servers {
		checking.Go(func() {
			defer contain(out, srv.id)
			s, err := n.dial(ctx, srv, out)
			if err != nil {
				out.Failed(srv.id, err)
				return
			}
			defer s.quit()
			for _, group := range set.groups {
				_, _, has, err := s.group(group)
				if err != nil {
					out.Failed(srv.id, err)
					return
				}
				mu.Lock()
				carried[group] = carried[group] || has
				mu.Unlock()
			}
			mu.Lock()
			answered++
			mu.Unlock()
		})
	}
	for _, x := range set.indexers {
		checking.Go(func() {
			defer contain(out, x.id)
			if err := n.checkIndexer(ctx, x, out); err != nil {
				out.Failed(x.id, err)
			}
		})
	}
	checking.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	var unknown []string
	for _, group := range set.groups {
		if answered > 0 && !carried[group] {
			unknown = append(unknown, group)
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("%w: none of your news servers carries %s; check the spelling under Newsgroups",
			sdk.ErrNotReady, strings.Join(unknown, ", "))
	}
	return nil
}

func (n *network) checkIndexer(ctx context.Context, x indexer, out sdk.Sink) error {
	root, body, err := n.call(ctx, x, out, feedLimit, url.Values{"t": {"caps"}})
	if err != nil {
		return err
	}
	var caps capabilities
	if root != "caps" || decoder(body).Decode(&caps) != nil {
		err := fmt.Errorf("%s does not answer like a Newznab indexer; %s", x.name, apiElsewhere)
		sdk.Tracef(out, "< %s: %v", x.name, err)
		return err
	}
	sdk.Tracef(out, "< %s: a Newznab indexer%s", x.name, x.mask(called(caps)))
	if strings.EqualFold(caps.Search.Available, "no") {
		return fmt.Errorf("%w: %s says it offers no search", sdk.ErrUnsupported, x.name)
	}
	root, _, err = n.call(ctx, x, out, feedLimit, url.Values{"t": {"search"}, "limit": {"1"}})
	if err != nil {
		return err
	}
	if root != "rss" {
		err := fmt.Errorf("%s does not answer a search like a Newznab indexer", x.name)
		sdk.Tracef(out, "< %s: %v", x.name, err)
		return err
	}
	if x.key == "" {
		sdk.Tracef(out, "< %s: the search is answered without an API key", x.name)
	} else {
		sdk.Tracef(out, "< %s: the search is answered: the API key is accepted", x.name)
	}
	return nil
}

// called says what an indexer calls itself, for the trace.
func called(caps capabilities) string {
	title, version := shorten(tidy(caps.Server.Title), 80), shorten(tidy(caps.Server.Version), 20)
	switch {
	case title != "" && version != "":
		return fmt.Sprintf(" (%s, API version %s)", title, version)
	case title != "":
		return fmt.Sprintf(" (%s)", title)
	}
	return ""
}
