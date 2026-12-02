package web

import (
	"context"
	"fmt"
	"net/url"
	"path"
	"strings"
	"unicode"

	"github.com/SaibotiX/strata/sdk"
)

// jsDelivr is the CDN that serves every file of every npm package and GitHub repository.
// Its API looks a file up by hash (https://data.jsdelivr.com/v1/spec.yaml):
//
//	GET /v1/lookup/hash/<sha256 hex>  200 with type, name, version and file; 404 when the
//	                                  hash is not in its index
//
// The index holds only files that were fetched through the CDN before, and of several files
// with one hash only the first: its 404 is no proof of absence. It can also list files the
// CDN has since lost, so every hit is confirmed at the CDN itself. The API has
// no rate limit; its makers ask to be told before 100 requests a minute are kept up.
const (
	jsdLookup = "https://data.jsdelivr.com/v1/lookup/hash/"
	jsdCDN    = "cdn.jsdelivr.net"
)

var jsDelivr = kind{
	SourceKind: sdk.SourceKind{
		Kind:     "jsdelivr",
		Name:     "jsDelivr",
		Summary:  "The CDN of npm packages and GitHub repositories: asked by SHA-256 for a file it has served before.",
		Fields:   []sdk.Field{},
		Defaults: []sdk.Source{{ID: "jsdelivr", Kind: "jsdelivr", Name: "jsDelivr", Off: true}},
	},
	locate: jsdLocate,
	check:  jsdCheck,
}

func jsdLocate(ctx context.Context, a *ask, f sdk.File) error {
	hash := f.Name("sha256")
	if !isHex(hash, 32) {
		return nil // the index knows files by SHA-256 only
	}
	r, err := a.get(ctx, jsdLookup+hash, jsdLookup+hash, nil)
	if err != nil {
		return err
	}
	switch r.status {
	case 200:
		var listed struct{ Type, Name, Version, File string }
		if err := a.decode(r, &listed); err != nil {
			return err
		}
		file, err := jsdPath(listed.Type, listed.Name, listed.Version, listed.File)
		if err != nil {
			a.tracef("< %s: 200, but for a file strata cannot address", r.host)
			return fmt.Errorf("%s listed a file strata cannot address: %w", r.host, err)
		}
		a.tracef("< %s: 200, lists it as %s", r.host, file[1:])
		there, err := a.confirm(ctx, sdk.Sighting{
			Locator: (&url.URL{Scheme: "https", Host: jsdCDN, Path: file}).String(),
			Title:   file[1:],
			Names:   []sdk.Name{{Scheme: "sha256", Value: hash}},
			Proof:   sdk.Asserted, // the index says so; the address itself names no hash
		})
		if err == nil && !there {
			a.tracef("%s lists a file its CDN no longer has: no copy there.", a.name())
			a.unsure()
		}
		return err
	case 404:
		a.tracef("< %s: 404, not among the files it has served before", r.host)
		a.unsure()
		return nil
	}
	return a.refused(r)
}

// jsdPath builds the path of a file at the CDN from a lookup answer, /type/name@version/file,
// and refuses an answer that would lead anywhere else.
func jsdPath(kind, name, version, file string) (string, error) {
	if kind != "npm" && kind != "gh" {
		return "", fmt.Errorf("unknown kind of package %q", kind)
	}
	p := "/" + kind + "/" + name + "@" + version + file
	if name == "" || version == "" || !strings.HasPrefix(file, "/") || p != path.Clean(p) ||
		len(p) > maxAddress || strings.ContainsFunc(p, unicode.IsControl) || strings.Contains(p, `\`) {
		return "", fmt.Errorf("not the path of a file")
	}
	return p, nil
}

// emptySHA256 is the SHA-256 of no bytes at all: a question that gives nothing away.
const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func jsdCheck(ctx context.Context, a *ask) error {
	r, err := a.get(ctx, jsdLookup+emptySHA256, jsdLookup+emptySHA256, nil)
	if err != nil {
		return err
	}
	if r.status != 200 && r.status != 404 {
		return a.refused(r)
	}
	a.tracef("< %s: %d, the lookup answers", r.host, r.status)
	return nil
}
