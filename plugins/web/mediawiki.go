package web

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// A MediaWiki site keeps the SHA-1 of every uploaded file, and its API finds files by it
// and by words (https://www.mediawiki.org/wiki/API:Allimages and API:Search):
//
//	list=allimages&aisha1=<hex>          the files whose current version has this SHA-1
//	generator=search&gsrnamespace=6      the file pages that match the words
//	meta=siteinfo                        the name of the site
//
// An empty list is no proof of absence: an older version of a file may still hold the
// bytes, and the API does not search those. Errors come with status 200 and an "error"
// object. Wikimedia asks for requests one after another, which a survey's single request
// to each wiki is.
var mediaWiki = kind{
	SourceKind: sdk.SourceKind{
		Kind: "mediawiki",
		Name: "Wiki (MediaWiki)",
		Summary: "The files uploaded to a MediaWiki site, asked by SHA-1 and searched by words. " +
			"None is built in: add the wikis you choose.",
		Fields: []sdk.Field{{
			Key: "api", Label: "API address", Kind: sdk.Text, Required: true,
			Help: "The address of the wiki's api.php, for example https://wiki.example.org/w/api.php.",
		}},
	},
	reach:  []string{"setting:mediawiki.api"},
	locate: mwLocate,
	search: mwSearch,
	check:  mwCheck,
}

// mwFacts are the facts asked for about every file.
const mwFacts = "url|size|sha1|timestamp"

// mwImage is one version of a file as the API describes it.
type mwImage struct {
	Title     string `json:"title"`
	URL       string `json:"url"`
	Size      int64  `json:"size"`
	SHA1      string `json:"sha1"`
	Timestamp string `json:"timestamp"`
}

// mwPage is a file page among search results.
type mwPage struct {
	Title  string    `json:"title"`
	Index  int       `json:"index"`
	Images []mwImage `json:"imageinfo"`
}

func mwLocate(ctx context.Context, a *ask, f sdk.File) error {
	hash := f.Name("sha1")
	if !isHex(hash, 20) {
		return nil // a wiki knows files by SHA-1 only
	}
	var answer struct {
		Images []mwImage `json:"allimages"`
	}
	limit := atMost(f.Limit)
	host, err := mwQuery(ctx, a, url.Values{
		"list": {"allimages"}, "aisha1": {hash}, "aiprop": {mwFacts}, "ailimit": {strconv.Itoa(limit)},
	}, &answer)
	if err != nil {
		return err
	}
	shown := 0
	for _, image := range answer.Images {
		if shown < limit { // whatever the wiki sends, no more than was asked for
			shown += mwFound(a, image, image.Title)
		}
	}
	if shown == 0 {
		a.tracef("< %s: 200, no file there has this SHA-1 now", host)
		a.unsure()
		return nil
	}
	a.tracef("< %s: 200, %d %s with this SHA-1", host, shown, plural(shown, "file", "files"))
	return nil
}

func mwSearch(ctx context.Context, a *ask, words string, limit int) error {
	var answer struct {
		Pages []mwPage `json:"pages"`
	}
	host, err := mwQuery(ctx, a, url.Values{
		"generator": {"search"}, "gsrsearch": {words}, "gsrnamespace": {"6"}, "gsrlimit": {strconv.Itoa(limit)},
		"prop": {"imageinfo"}, "iiprop": {mwFacts},
	}, &answer)
	if err != nil {
		return err
	}
	// The pages come in the order of their ids; "index" is their rank in the search.
	slices.SortStableFunc(answer.Pages, func(x, y mwPage) int { return cmp.Compare(x.Index, y.Index) })
	shown := 0
	for _, page := range answer.Pages {
		if len(page.Images) > 0 && shown < limit {
			shown += mwFound(a, page.Images[0], page.Title)
		}
	}
	a.tracef("< %s: 200, %d %s", host, shown, plural(shown, "file", "files"))
	return nil
}

func mwCheck(ctx context.Context, a *ask) error {
	var answer struct {
		General struct {
			Sitename  string `json:"sitename"`
			Generator string `json:"generator"`
		} `json:"general"`
	}
	host, err := mwQuery(ctx, a, url.Values{"meta": {"siteinfo"}, "siprop": {"general"}}, &answer)
	if err != nil {
		return err
	}
	if answer.General.Generator == "" {
		a.tracef("< %s: 200, but not as a MediaWiki site answers", host)
		return fmt.Errorf("%w: the API address of %s answers, but not as a MediaWiki site does", sdk.ErrNotReady, a.name())
	}
	a.tracef("< %s: 200, it is %s (%s)", host, answer.General.Sitename, answer.General.Generator)
	return nil
}

// mwFound reports one file and says how many it reported: none if the wiki gave no usable
// address for it.
func mwFound(a *ask, image mwImage, title string) int {
	u, err := webURL(image.URL)
	if err != nil || len(image.URL) > maxAddress {
		return 0
	}
	// The address of a file is its path. Wikimedia appends parameters that track where
	// a link was copied from; they are not part of the copy's identity.
	u.RawQuery, u.User = "", nil
	found := sdk.Sighting{Locator: canonical(u), Title: title, Size: max(image.Size, 0), Holder: strings.ToLower(u.Host), Copies: 1}
	if uploaded, err := time.Parse(time.RFC3339, image.Timestamp); err == nil {
		found.Born = a.net.plausible(uploaded) // the wiki's record of when these bytes arrived
	}
	if isHex(image.SHA1, 20) {
		found.Names, found.Proof = []sdk.Name{{Scheme: "sha1", Value: image.SHA1}}, sdk.Asserted
	}
	a.found(found)
	return 1
}

// mwQuery puts one action=query request to the wiki and decodes the "query" part of the
// answer into v. It returns the host that answered.
func mwQuery(ctx context.Context, a *ask, params url.Values, v any) (string, error) {
	params.Set("action", "query")
	params.Set("format", "json")
	params.Set("formatversion", "2")
	target, shown, err := address(a.row.Values["api"], params)
	if err != nil {
		return "", fmt.Errorf("%w: the API address of %s is %v", sdk.ErrNotReady, a.name(), err)
	}
	r, err := a.get(ctx, target, shown, nil)
	if err != nil {
		return "", err
	}
	if r.status != 200 {
		return "", a.refused(r)
	}
	var envelope struct {
		Error *struct {
			Code string `json:"code"`
			Info string `json:"info"`
		} `json:"error"`
		Query json.RawMessage `json:"query"`
	}
	if err := a.decode(r, &envelope); err != nil {
		return "", err
	}
	if e := envelope.Error; e != nil {
		a.tracef("< %s: 200, but with the error %q", r.host, e.Code)
		if e.Code == "ratelimited" || e.Code == "maxlag" {
			a.net.rest(a.out, r.host, 0)
			return "", sdk.Busy(0, "%s says it is too busy (%s)", a.name(), e.Code)
		}
		return "", fmt.Errorf("%s answered with an error: %s (%s)", a.name(), e.Info, e.Code)
	}
	if len(envelope.Query) == 0 {
		return r.host, nil // a search without a hit has no "query" part at all
	}
	if err := json.Unmarshal(envelope.Query, v); err != nil {
		a.tracef("< %s: 200, but not the JSON this source answers with", r.host)
		return "", unreadable(r.host, r.body)
	}
	return r.host, nil
}
