package web

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// Software Heritage archives source code and stores every file under its hashes, so it
// answers "do you hold these bytes?" with a plain yes or no. Its API is at
// https://archive.softwareheritage.org/api/1/:
//
//	GET content/[sha1_git|sha256|sha1]:<hex>/  200 with length, status, checksums; 404 when
//	                                           the content is not in the archive
//	GET origin/search/<words>/                 200 with the archived repositories whose
//	                                           address matches the words
//	GET ping/                                  200 "pong"
//
// Every address may make 120 requests an hour, 1200 with a token, and searches have a
// budget of their own; a 429 says when to come back.
const swhBase = "https://archive.softwareheritage.org"

var softwareHeritage = kind{
	SourceKind: sdk.SourceKind{
		Kind: "softwareheritage",
		Name: "Software Heritage",
		Summary: "The archive of the world's source code: asked by hash for a single file, " +
			"and searched by words for the addresses of archived repositories.",
		Fields: []sdk.Field{{
			Key: "token", Label: "Access token", Kind: sdk.Secret,
			Help: "Optional: a token from your Software Heritage account raises the limit from 120 to 1200 requests an hour.",
		}},
		Defaults: []sdk.Source{{ID: "softwareheritage", Kind: "softwareheritage", Name: "Software Heritage", Off: true}},
	},
	locate: swhLocate,
	search: swhSearch,
	check:  swhCheck,
}

// swhNames lists the names the archive can be asked by, best first, with what it calls
// them and their size in bytes. The git blob id comes first because it is the archive's
// own identifier: the answer to it is an answer about one exact locator.
var swhNames = []struct {
	scheme, theirs string
	size           int
}{{"gitblob", "sha1_git", 20}, {"sha256", "sha256", 32}, {"sha1", "sha1", 20}}

func swhLocate(ctx context.Context, a *ask, f sdk.File) error {
	by := ""
	for _, name := range swhNames {
		if value := f.Name(name.scheme); isHex(value, name.size) {
			by = name.theirs + ":" + value
			break
		}
	}
	if by == "" {
		return nil // the file has no name this archive can be asked by
	}
	r, err := swhGet(ctx, a, "/api/1/content/"+by+"/")
	if err != nil {
		return err
	}
	switch r.status {
	case 200:
		var content struct {
			Length    int64  `json:"length"`
			Status    string `json:"status"`
			Checksums struct {
				SHA1    string `json:"sha1"`
				SHA1Git string `json:"sha1_git"`
				SHA256  string `json:"sha256"`
			} `json:"checksums"`
		}
		if err := a.decode(r, &content); err != nil {
			return err
		}
		if !isHex(content.Checksums.SHA1Git, 20) {
			a.tracef("< %s: 200, but without the identifier of the content", r.host)
			return unreadable(r.host, nil)
		}
		if content.Status != "visible" {
			// The archive knows the bytes but does not give them out: neither a copy
			// that is there, nor proof that there is none.
			a.tracef("< %s: 200, known but not given out (status %q)", r.host, content.Status)
			a.unsure()
			return nil
		}
		a.tracef("< %s: 200, holds it, %d bytes", r.host, content.Length)
		found := sdk.Sighting{
			Locator: swhLocator(content.Checksums.SHA1Git),
			Title:   "swh:1:cnt:" + content.Checksums.SHA1Git,
			Size:    max(content.Length, 0),
			Holder:  r.host,
			Copies:  1,
			Proof:   sdk.Addressed,
		}
		theirs := map[string]string{"sha1_git": content.Checksums.SHA1Git, "sha256": content.Checksums.SHA256, "sha1": content.Checksums.SHA1}
		for _, name := range swhNames {
			if value := theirs[name.theirs]; isHex(value, name.size) {
				found.Names = append(found.Names, sdk.Name{Scheme: name.scheme, Value: value})
			}
		}
		a.found(found)
		return nil
	case 404:
		a.tracef("< %s: 404, not in the archive", r.host)
		a.nothing()
		if value := f.Name("gitblob"); by == "sha1_git:"+value {
			a.gone(swhLocator(value)) // the question was about exactly this locator
		}
		return nil
	}
	return swhRefused(a, r)
}

// swhLocator is the address of a content's bytes. It is made from the git blob id whatever
// name the archive was asked by, so that one content always has one locator.
func swhLocator(gitblob string) string {
	return swhBase + "/api/1/content/sha1_git:" + gitblob + "/raw/"
}

func swhSearch(ctx context.Context, a *ask, words string, limit int) error {
	if words == "." || words == ".." {
		return nil // as a path segment these are no words, they are a way up
	}
	r, err := swhGet(ctx, a, "/api/1/origin/search/"+url.PathEscape(words)+"/?limit="+strconv.Itoa(limit)+"&with_visit=true")
	if err != nil {
		return err
	}
	if r.status != 200 {
		return swhRefused(a, r)
	}
	var origins []struct {
		URL string `json:"url"`
	}
	if err := a.decode(r, &origins); err != nil {
		return err
	}
	shown := 0
	for _, origin := range origins {
		if shown == limit {
			break
		}
		if origin.URL == "" || len(origin.URL) > maxAddress {
			continue
		}
		shown++
		a.found(sdk.Sighting{
			// The copy is the archived one, so the locator is its page in the archive;
			// the origin itself may be long gone.
			Locator: swhBase + "/browse/origin/directory/?origin_url=" + url.QueryEscape(origin.URL),
			Title:   origin.URL,
			Holder:  r.host,
			Copies:  1,
		})
	}
	a.tracef("< %s: 200, %d archived %s", r.host, shown, plural(shown, "repository", "repositories"))
	return nil
}

func swhCheck(ctx context.Context, a *ask) error {
	r, err := swhGet(ctx, a, "/api/1/ping/")
	if err != nil {
		return err
	}
	if r.status != 200 {
		return swhRefused(a, r)
	}
	a.tracef("< %s: 200, it answers", r.host)
	return nil
}

// swhGet puts one request to the archive, with the row's token if it has one. The token
// travels in a header and never in the address, so the address can be traced as it is.
func swhGet(ctx context.Context, a *ask, pathAndQuery string) (*reply, error) {
	var header map[string]string
	if token := swhToken(a); token != "" {
		header = map[string]string{"Authorization": "Bearer " + token}
	}
	return a.get(ctx, swhBase+pathAndQuery, swhBase+pathAndQuery, header)
}

// swhToken is the row's token as it goes into a header field: a pasted token often comes
// with a line break.
func swhToken(a *ask) string { return strings.TrimSpace(a.row.Values["token"]) }

// swhRefused is refused, knowing that the archive answers 401 or 403 to a token it does
// not accept.
func swhRefused(a *ask, r *reply) error {
	if (r.status == 401 || r.status == 403) && swhToken(a) != "" {
		a.tracef("< %s: %d, the access token was not accepted", r.host, r.status)
		return fmt.Errorf("%w: %s did not accept the access token (it answered %d)", sdk.ErrAuth, a.name(), r.status)
	}
	return a.refused(r)
}
