package usenet

// Handoff: the NZB file another program needs to fetch a sighting. For a post it is
// written here from the articles in the sighting's memo, which costs nothing. For a
// release an indexer lists it is fetched from that indexer (t=get), which the indexer
// counts as one of the user's downloads; the sighting's Handoff label says so beforehand.
// An indexer that asked to be left alone is not asked for it before its time (newznab.go,
// call), and the error says for how much longer.
//
// The sighting comes back through the interface: its locator and memo are read as a
// stranger's, and the indexer that is asked is always one from the settings.

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

func (n *network) Handoff(ctx context.Context, s sdk.Sighting) (sdk.Document, error) {
	if err := ctx.Err(); err != nil {
		return sdk.Document{}, err
	}
	if guid, isRelease := parseRelease(s.Locator); isRelease {
		for _, x := range readSetup(n.host.Settings()).indexers {
			if x.id == s.Source {
				return n.download(ctx, x, guid, s.Title)
			}
		}
		return sdk.Document{}, fmt.Errorf("%w: the indexer that listed this release is no longer in the settings", sdk.ErrNotReady)
	}
	var p *post
	if id, isArticle := parseNews(s.Locator); isArticle {
		p = readMemo(s.Memo, id)
	}
	if p == nil || !p.listed || p.encoded() == 0 {
		return sdk.Document{}, fmt.Errorf("%w: strata does not know every article of this post, so it cannot write an NZB file for it", sdk.ErrUnsupported)
	}
	return sdk.Document{Name: fileName(p.title()), Type: nzbType, Data: writeNZB(p)}, nil
}

// download fetches the NZB file of a release from the indexer that listed it.
func (n *network) download(ctx context.Context, x indexer, guid, title string) (sdk.Document, error) {
	root, body, err := n.call(ctx, x, silent{}, nzbLimit, url.Values{"t": {"get"}, "id": {guid}})
	switch {
	case errors.Is(err, errUnlisted):
		return sdk.Document{}, fmt.Errorf("%s no longer lists this release", x.name)
	case err != nil:
		return sdk.Document{}, err
	case root != "nzb":
		return sdk.Document{}, fmt.Errorf("%s sent something else than an NZB file", x.name)
	}
	return sdk.Document{Name: fileName(title), Type: nzbType, Data: body}, nil
}

// fileName makes the name of an NZB file from a title.
func fileName(title string) string {
	name := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7F || strings.ContainsRune(`/\:*?"<>|`, r) {
			return '_'
		}
		return r
	}, tidy(title))
	if name = strings.Trim(clip(name, 150), " ."); name == "" {
		name = "post"
	}
	return name + ".nzb"
}

// silent is the sink of a hand-off, which has no trace to write to.
type silent struct{}

func (silent) Trace(string)         {}
func (silent) Found(sdk.Sighting)   {}
func (silent) Gone(string, string)  {}
func (silent) Nothing(string)       {}
func (silent) Failed(string, error) {}
