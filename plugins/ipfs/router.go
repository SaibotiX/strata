package ipfs

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// A router answers "who offers this content id?" over HTTPS, so that a program need not
// join the network as a peer. The Delegated Routing V1 HTTP API (specs.ipfs.tech):
//
//	GET <address>/routing/v1/providers/<cid>   Accept: application/json
//	200  {"Providers":[{"Schema":"peer","ID":"..","Addrs":[..],"Protocols":[..]}, ..]}
//	     at most 100 records; several records can name one peer
//	200  {"Providers":[]}, or null: none known
//	404  "MUST be interpreted as 200 with 0 results" (some routers answer so)
//	422  the content id was not accepted; 429 with Retry-After: too many requests
//	Cache-Control: max-age says how long the answer is good for
//
// A router is asked by the hash inside the CID, so it can only be asked about the root of
// a tree, never about a path below it. Providers announce themselves and their records
// expire after 48 hours: a list is "announced within two days", an empty list is "nobody
// this router knows of now". Peer ids and addresses are counted and then forgotten.
//
// A record is about one block: its key is the block's hash (the libp2p Kademlia DHT
// specification: "the keys for provider records are multihashes"), and Kubo announces
// every block it stores by default. So a provider of a tree's root has said that it has
// the root. The network reads that as "has the content": a node may announce roots alone,
// and whoever fetches asks the root's providers for the blocks below. strata reads
// it the same way and asks no peer.
var routerKind = sdk.SourceKind{
	Kind: "router",
	Name: "Router",
	Summary: "A service that tells who offers a content id, so that strata need not join the network itself. " +
		"For a file that was cut into several blocks the id is that of its first block, which lists the others: " +
		"whoever offers that block counts as a holder of your file, as everywhere on IPFS, and nobody is asked " +
		"for the rest. None is built in: add the routers you choose. A router that is on is also asked in the " +
		"background, when strata checks your files again.",
	Fields: []sdk.Field{{
		Key: "address", Label: "Address", Kind: sdk.Text, Required: true,
		Help: "The web address of a delegated routing service, for example https://router.example.org/routing/v1.",
	}},
}

// routerEndpoint reads the address of a router row. People write it with and without the
// path of the API, and kubo's settings name the providers endpoint in full: all are taken.
func routerEndpoint(row sdk.Source) (endpoint, error) {
	e, err := parseEndpoint(row.Values["address"])
	if err != nil {
		return endpoint{}, err
	}
	switch path := e.base.Path; {
	case strings.HasSuffix(path, "/routing/v1/providers"):
	case strings.HasSuffix(path, "/routing/v1"):
		e.base.Path += "/providers"
	default:
		e.base.Path += "/routing/v1/providers"
	}
	return e.described(), nil
}

// providers asks a router who offers a CID. It returns the number of different providers
// the router lists, 0 for its explicit "none", and how long the router says the answer is
// good for.
func (n *network) providers(ctx context.Context, out sdk.Sink, e endpoint, id cid) (count int, fresh time.Duration, err error) {
	target, shown := e.under("/"+id.String(), nil)
	r, err := n.send(ctx, out, e, "GET", target, shown, map[string]string{"Accept": "application/json"})
	if err != nil {
		return 0, 0, err
	}
	switch r.status {
	case 200:
	case 404:
		sdk.Tracef(out, "< %s: 404, which a router means as \"no providers\"", e.host)
		return 0, 0, nil
	default:
		return 0, 0, n.refusal(out, e, r)
	}
	var answer struct {
		Providers json.RawMessage
	}
	var records []struct {
		ID string
	}
	if json.Unmarshal(r.body, &answer) != nil || answer.Providers == nil || json.Unmarshal(answer.Providers, &records) != nil {
		sdk.Tracef(out, "< %s: 200, but not the list of providers a router answers with", e.host)
		return 0, 0, unreadable(e.host, r.body)
	}
	peers := map[string]bool{}
	for _, record := range records {
		if record.ID != "" {
			peers[record.ID] = true
		}
	}
	switch {
	case len(records) == 0:
		sdk.Tracef(out, "< %s: 200, no providers", e.host)
		return 0, 0, nil
	case len(peers) == 0:
		sdk.Tracef(out, "< %s: 200, %d records, none of which names a provider", e.host, len(records))
		return 0, 0, fmt.Errorf("%s lists records that name no provider: strata cannot read them", e.host)
	}
	sdk.Tracef(out, "< %s: 200, %d %s", e.host, len(peers), plural(len(peers), "provider", "providers"))
	return len(peers), maxAge(r.header), nil
}

// unreadable is the error for an answer that is not what a router answers with.
func unreadable(host string, body []byte) error {
	if strings.HasPrefix(strings.TrimSpace(string(body[:min(len(body), 64)])), "<") {
		return fmt.Errorf("%s answered with a web page instead of data: the address may not be that of a routing service", host)
	}
	return fmt.Errorf("%s answered something strata cannot read: the address may not be that of a routing service", host)
}

// longestFresh bounds how long an answer is reused however long its router calls it good:
// provider records themselves last 48 hours, and a faulty or hostile max-age must not keep
// a copy "there" for good.
const longestFresh = 24 * time.Hour

// maxAge reads how long an answer may be reused from Cache-Control (RFC 9111): its
// max-age, and nothing if the answer must not be stored or reused.
func maxAge(h sdk.Header) time.Duration {
	var age time.Duration
	for directive := range strings.SplitSeq(h.Get("Cache-Control"), ",") {
		key, value, _ := strings.Cut(strings.TrimSpace(directive), "=")
		switch strings.ToLower(key) {
		case "no-store", "no-cache":
			return 0
		case "max-age":
			if n, err := strconv.ParseInt(strings.Trim(value, `"`), 10, 64); err == nil {
				age = seconds(n, longestFresh)
			}
		}
	}
	return age
}

// memo is what a copy at a router carries to its next re-check: the time until which the
// router called its answer good, so that it is not asked again before.
type memo struct {
	Until int64 `json:"until,omitempty"` // Unix seconds
}

// routerMemo writes the memo of a copy whose answer is good until a time; none for no time.
func routerMemo(until time.Time) string {
	if until.IsZero() {
		return ""
	}
	raw, _ := json.Marshal(memo{Until: until.Unix()})
	return string(raw)
}

// stillFresh returns how many providers a known copy stands for if its router's last
// answer is still good, and until when. A memo that is not understood, or that claims more
// than a router can grant, is ignored: the router is then asked.
func stillFresh(known *sdk.Sighting, now time.Time) (copies int, until time.Time, ok bool) {
	if known == nil || known.Copies < 1 {
		return 0, time.Time{}, false
	}
	var m memo
	if json.Unmarshal([]byte(known.Memo), &m) != nil {
		return 0, time.Time{}, false
	}
	until = time.Unix(m.Until, 0)
	if !until.After(now) || until.After(now.Add(longestFresh)) {
		return 0, time.Time{}, false
	}
	return known.Copies, until, true
}

// askRouter puts every question to one router row: one request for each content id, which
// answers for every path below it. It returns an error when the row could not be asked.
func (n *network) askRouter(ctx context.Context, out sdk.Sink, row sdk.Source, questions []question) error {
	e, err := routerEndpoint(row)
	if err != nil {
		return err
	}
	// quiet: it listed nobody for something it never showed. said: it reported a copy,
	// or one gone.
	quiet, said := false, false
	for _, same := range byID(questions) {
		first := same[0]
		copies, until := 0, time.Time{}
		for _, q := range same {
			if c, u, ok := stillFresh(q.known, n.host.Now()); ok && u.After(until) {
				copies, until = c, u
			}
		}
		if copies > 0 {
			sdk.Tracef(out, "%s is not asked again about %s: it called its last answer (%d %s) good until %s.",
				name(row), first.id, copies, plural(copies, "provider", "providers"), until.UTC().Format("15:04 UTC"))
		} else {
			var fresh time.Duration
			if copies, fresh, err = n.providers(ctx, out, e, first.id); err != nil {
				return err
			}
			if fresh > 0 {
				until = n.host.Now().Add(fresh)
			}
		}
		memo := routerMemo(until)
		for _, q := range same {
			switch {
			case copies > 0:
				s := q.sighting(row.ID)
				s.Copies, s.Memo = copies, memo
				out.Found(s)
				said = true
			case q.known != nil:
				// The row that said "there" now says "not there": its own word ends its copy.
				out.Gone(row.ID, q.locator())
				said = true
			default:
				quiet = true
			}
		}
	}
	if quiet && !said {
		// Asked, and nobody listed: no copy and no "no", since records expire.
		sdk.Unsure(out, row.ID)
	}
	return nil
}

// checkRouter asks a router about a content id nobody can have, which shows that it
// answers and gives nothing away.
func (n *network) checkRouter(ctx context.Context, out sdk.Sink, row sdk.Source) error {
	e, err := routerEndpoint(row)
	if err != nil {
		return err
	}
	count, _, err := n.providers(ctx, out, e, nobodys)
	if err != nil {
		return err
	}
	if count > 0 {
		return fmt.Errorf("%s lists providers for a content id that nothing can have: it does not answer as a router does", e.host)
	}
	sdk.Tracef(out, "%s answers.", name(row))
	return nil
}

// nobodys is the CID of a raw block whose SHA-256 would be all zeros. No bytes are known
// to hash to that, so a question about it tells nobody anything, and every strata asks
// the same one: a router's cache answers most of them. A gateway is asked about it too,
// to tell its yes from that of a server that says yes to everything (gateway.go).
var nobodys = cid{codec: codecRaw, hash: hashSHA256, digest: make([]byte, 32)}
