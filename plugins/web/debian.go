package web

import (
	"context"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// snapshot.debian.org keeps every file the Debian archives have carried since 2005, stored
// under its SHA-1. Its machine-readable interface is described in the snapshot service's
// API description:
//
//	GET /mr/file/<sha1 hex>/info  200 with "result": where and when the file was seen, an
//	                              empty list for a hash it does not know (the description
//	                              says 404; both are read as "no")
//	GET /file/<sha1 hex>          the file itself; 403 or 451 where it was withdrawn
//
// The store is addressed by hash, so its "no" is proof. A listed file can have been
// withdrawn, so a hit is confirmed at the file's own address. The service is run by
// volunteers and states no limits: one request for a miss, two for a hit.
const snapBase = "https://snapshot.debian.org"

var debianSnapshot = kind{
	SourceKind: sdk.SourceKind{
		Kind:     "debiansnapshot",
		Name:     "Debian snapshot archive",
		Summary:  "Every file the Debian archives have carried since 2005, packages and sources: asked by SHA-1.",
		Fields:   []sdk.Field{},
		Defaults: []sdk.Source{{ID: "debian-snapshot", Kind: "debiansnapshot", Name: "Debian snapshot archive", Off: true}},
	},
	locate: snapLocate,
	check:  snapCheck,
}

// snapSeen is one place and time the archive saw a file.
type snapSeen struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	FirstSeen string `json:"first_seen"`
}

func snapLocate(ctx context.Context, a *ask, f sdk.File) error {
	hash := f.Name("sha1")
	if !isHex(hash, 20) {
		return nil // the archive knows files by SHA-1 only
	}
	seen, host, err := snapInfo(ctx, a, hash)
	if err != nil {
		return err
	}
	locator := snapBase + "/file/" + hash
	if len(seen) == 0 {
		a.tracef("< %s: not in the archive", host)
		a.nothing()
		a.gone(locator) // the question was about exactly this locator
		return nil
	}
	// The archive vouches for the earliest time it saw the bytes, under the name they had then.
	listed := sdk.Sighting{Locator: locator, Names: []sdk.Name{{Scheme: "sha1", Value: hash}}, Proof: sdk.Addressed}
	for _, s := range seen {
		at, err := time.Parse("20060102T150405Z", s.FirstSeen)
		if err != nil {
			continue
		}
		if at = a.net.plausible(at); !at.IsZero() && (listed.Born.IsZero() || at.Before(listed.Born)) {
			listed.Born, listed.Title, listed.Size = at, s.Name, max(s.Size, 0)
		}
	}
	if listed.Title == "" {
		listed.Title, listed.Size = seen[0].Name, max(seen[0].Size, 0)
	}
	a.tracef("< %s: 200, seen in %d %s, first as %s", host, len(seen), plural(len(seen), "place", "places"), listed.Title)
	there, err := a.confirm(ctx, listed)
	if err == nil && !there {
		a.tracef("%s lists the file but no longer has it: no copy there.", a.name())
		a.unsure()
	}
	return err
}

// emptySHA1 is the SHA-1 of no bytes at all: a question that gives nothing away.
const emptySHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"

func snapCheck(ctx context.Context, a *ask) error {
	_, host, err := snapInfo(ctx, a, emptySHA1)
	if err != nil {
		return err
	}
	a.tracef("< %s: the lookup answers", host)
	return nil
}

// snapInfo asks where and when the archive saw the file with a SHA-1. An empty list means
// it never did.
func snapInfo(ctx context.Context, a *ask, hash string) ([]snapSeen, string, error) {
	r, err := a.get(ctx, snapBase+"/mr/file/"+hash+"/info", snapBase+"/mr/file/"+hash+"/info", nil)
	if err != nil {
		return nil, "", err
	}
	switch r.status {
	case 200:
		var info struct {
			Result []snapSeen `json:"result"`
		}
		if err := a.decode(r, &info); err != nil {
			return nil, "", err
		}
		return info.Result, r.host, nil
	case 404:
		return nil, r.host, nil
	}
	return nil, "", a.refused(r)
}
