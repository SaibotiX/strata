package web

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// SearXNG is the meta-search people run for themselves, and its JSON answer has become a
// small standard: GET <address>?q=<words>&format=json returns {"results": [{"url", "title",
// "content"}, ...]}. Two services speak it:
//
//   - Mwmbl, a non-profit index of web pages, at https://api.mwmbl.org/api/v2/search/. No key
//     is needed for 1000 requests a month from one address, one a second; it ignores
//     "format".
//   - A SearXNG instance of the user's own. An instance answers 403 until "json" is listed
//     under search.formats in its settings.
//
// No row ships: which search strata asks is the user's to choose and enter.
var searx = kind{
	SourceKind: sdk.SourceKind{
		Kind: "searx",
		Name: "Web search (SearXNG format)",
		Summary: "A search of web pages by words. None is built in: add a search in this format, such as a " +
			"SearXNG instance of your own once its JSON format is on.",
		Fields: []sdk.Field{{
			Key: "url", Label: "Search address", Kind: sdk.Text, Required: true,
			Help: "Where the words are sent, for example https://search.example.org/search.",
		}},
	},
	reach:  []string{"setting:searx.url"},
	search: searxSearch,
	check:  searxCheck,
}

// searxResult is one result. The address is null for results that are not pages.
type searxResult struct {
	URL   *string `json:"url"`
	Title string  `json:"title"`
}

func searxSearch(ctx context.Context, a *ask, words string, limit int) error {
	results, host, err := searxAsk(ctx, a, words)
	if err != nil {
		return err
	}
	shown := 0
	for _, result := range results {
		if shown == limit {
			break
		}
		if result.URL == nil || len(*result.URL) > maxAddress {
			continue
		}
		u, err := webURL(*result.URL)
		if err != nil {
			continue // an index may list anything; only web addresses are copies on the web
		}
		shown++
		title := result.Title
		if title == "" {
			title = canonical(u)
		}
		a.found(sdk.Sighting{Locator: canonical(u), Title: title, Holder: strings.ToLower(u.Host), Copies: 1})
	}
	a.tracef("< %s: 200, %d %s", host, shown, plural(shown, "page", "pages"))
	return nil
}

// searxCheck asks one small question of nobody's concern: only a real search shows that the
// service answers in JSON.
func searxCheck(ctx context.Context, a *ask) error {
	_, host, err := searxAsk(ctx, a, "strata")
	if err != nil {
		return err
	}
	a.tracef("< %s: 200, it answers searches", host)
	return nil
}

func searxAsk(ctx context.Context, a *ask, words string) ([]searxResult, string, error) {
	target, shown, err := address(a.row.Values["url"], url.Values{"q": {words}, "format": {"json"}})
	if err != nil {
		return nil, "", fmt.Errorf("%w: the search address of %s is %v", sdk.ErrNotReady, a.name(), err)
	}
	r, err := a.get(ctx, target, shown, nil)
	if err != nil {
		return nil, "", err
	}
	switch r.status {
	case 200:
		var answer struct {
			Results []searxResult `json:"results"`
		}
		if err := a.decode(r, &answer); err != nil {
			return nil, "", err
		}
		return answer.Results, r.host, nil
	case 403:
		a.tracef("< %s: 403, it does not answer in JSON", r.host)
		return nil, "", fmt.Errorf("%w: %s refuses to answer in JSON (403); a SearXNG instance does so until \"json\" is listed under search.formats in its settings",
			sdk.ErrNotReady, a.name())
	}
	return nil, "", a.refused(r)
}
