package internetarchive

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

// The Wayback Machine, asked through the index of its captures, the CDX server (its
// README):
//
//	GET /cdx/search/cdx?url=<address>&output=json&fl=timestamp,original,digest
//	    &filter=digest:<SHA-1 in base32>&limit=<n>   or   &from=<time>&to=<time>
//
//	200 [["timestamp","original","digest"],["20200101000000","https://example.org/file","<SHA-1 in base32>"],..]
//	    the captures of the address, oldest first; "original" is the address as it was
//	    captured (the index treats http and https, "www." and the port as one address)
//	200 []   no capture of the address, or none that passes the filter
//	403      with x-archive-wayback-runtime-error: the archive does not show what it has of
//	         this address ("Blocked Site Error" for a site that is excluded)
//	429      too many requests
//
// "digest" is the SHA-1 of what the address served, so a capture that was served in a
// content coding (gzip) carries the digest of the coded bytes and is never found by a
// file's SHA-1. The index gives no size of the file: its "length" is the stored record.
//
// A capture is reported under the address that returns the bytes as they were captured,
// /web/<time>id_/<address>; without "id_" the archive rewrites pages for viewing.
const (
	waybackHost = "web.archive.org"
	cdxBase     = "https://" + waybackHost + "/cdx/search/cdx"
	captureBase = "https://" + waybackHost + "/web/"
	// asCaptured marks, in a capture's address, that the bytes are wanted as captured.
	asCaptured = "id_/"
	// stamp is the form of a capture's time: 14 digits, UTC.
	stamp = "20060102150405"

	// maxLinks is how many links, and how many known captures, are asked about in one
	// survey: each costs the index one request.
	maxLinks = 20
)

// capture is one row of the index.
type capture struct {
	time    string // 14 digits
	address string // as it was captured
	sha1    string // hex; "" where the index gives no SHA-1
}

// locateCaptures asks the index, for each link, for the first capture of that address with
// the file's bytes, and then about every known capture that no link led to again. The first
// capture is the one that dates the file; later captures of the same bytes are not reported:
// they would add nothing but a new copy to the ledger at every survey.
func (a *ask) locateCaptures(ctx context.Context, sha1 string, links, known []sdk.Sighting) error {
	reported := map[string]bool{}
	// quiet: the index answered for a link without a capture of these bytes. said: a
	// known capture was reported, still there or gone.
	quiet, said := false, false
	switch {
	case len(links) == 0:
	case !isHex(sha1, 20):
		a.tracef("The links are not asked about: the Wayback Machine knows what it captured by SHA-1, and the file's was not given.")
	default:
		if extra := len(links) - maxLinks; extra > 0 {
			a.tracef("%d %s not asked about: strata asks about %d in one survey.", extra, plural(extra, "link is", "links are"), maxLinks)
			links = links[:maxLinks]
		}
		digest := sdk.Name{Scheme: "sha1", Value: sha1}.Base32()
		for _, link := range links {
			if ctx.Err() != nil {
				return nil // cut short: what is left stays unasked, which is nobody's failure
			}
			u, err := webURL(link.Locator)
			if err != nil {
				a.tracef("A link is not asked about: it is %v.", err)
				continue
			}
			// The archive is asked about the address alone: a login in a link is nothing it
			// could have captured under, and a fragment never reaches a server.
			asked := *u
			asked.User, asked.Fragment, asked.RawFragment = nil, "", ""
			rows, withheld, err := a.captures(ctx, asked.String(), shownLink(u), url.Values{"filter": {"digest:" + digest}, "limit": {"1"}})
			if err != nil {
				return err
			}
			if withheld != "" {
				a.out.Failed(a.row.ID, fmt.Errorf("%s: %s", shownLink(u), withheld))
				continue
			}
			var first *capture
			for i := range rows {
				if rows[i].sha1 == sha1 {
					first = &rows[i]
					break
				}
			}
			switch {
			case len(rows) == 0:
				a.tracef("< %s: 200, no capture of this address has these bytes", a.host)
				quiet = true
			case first == nil:
				a.tracef("< %s: 200, but with a capture of other bytes than were asked for: left out", a.host)
				quiet = true
			default:
				s := a.captureSighting(first.time, first.address, first.sha1)
				if reported[s.Locator] {
					a.tracef("< %s: 200, the capture already reported: this link is another address of it", a.host)
					continue
				}
				reported[s.Locator] = true
				s.Via = link.Locator
				a.tracef("< %s: 200, first captured with these bytes on %s", a.host, when(first.time))
				a.found(s)
			}
		}
	}

	rechecked := 0
	for _, k := range known {
		if reported[k.Locator] {
			continue // a link led to it again
		}
		if ctx.Err() != nil {
			return nil
		}
		at, address, ok := captureOf(k.Locator)
		if !ok {
			a.tracef("A known copy is not re-checked: its address is not that of a capture.")
			continue
		}
		if rechecked++; rechecked > maxLinks {
			a.tracef("Further known captures are not re-checked: strata asks about %d in one survey.", maxLinks)
			break
		}
		shown := address
		if u, err := webURL(address); err == nil {
			shown = shownLink(u)
		}
		rows, withheld, err := a.captures(ctx, address, shown, url.Values{"from": {at}, "to": {at}, "limit": {"10"}})
		if err != nil {
			return err
		}
		if withheld != "" {
			// Withheld is not gone: the archive may show the capture again.
			a.out.Failed(a.row.ID, fmt.Errorf("the capture of %s on %s: %s", shown, when(at), withheld))
			continue
		}
		said = true // gone or still there: reported below
		var still *capture
		for i := range rows {
			if rows[i].time == at && (still == nil || rows[i].address == address) {
				still = &rows[i]
			}
		}
		if still == nil {
			a.tracef("< %s: 200, no capture of this address at that time any more", a.host)
			a.out.Gone(a.row.ID, k.Locator)
			continue
		}
		a.tracef("< %s: 200, the capture of %s is still there", a.host, when(at))
		s := a.captureSighting(at, address, still.sha1)
		s.Via = k.Via // the link that led to it, also when the link is no longer passed on
		a.found(s)
	}
	if quiet && !said && len(reported) == 0 {
		// Asked about a link, and neither a capture nor a "no": the same bytes may have
		// been captured at any other address. A link or a capture the archive does not
		// show fails beside that, and does not take it back.
		sdk.Unsure(a.out, a.row.ID)
	}
	return nil
}

// checkCaptures asks the index for the first capture of the archive's own address.
func (a *ask) checkCaptures(ctx context.Context) error {
	_, withheld, err := a.captures(ctx, itemsHost, itemsHost, url.Values{"limit": {"1"}})
	if err != nil {
		return err
	}
	if withheld != "" {
		return errors.New(withheld)
	}
	a.tracef("< %s: 200, the index of captures answers", a.host)
	return nil
}

// captures asks the index for captures of one address; narrow says which of them. shown is
// the address as a trace may show it. It returns the rows that can be read, or in withheld
// the words for an address the archive does not show. An error means the index could not
// be asked.
func (a *ask) captures(ctx context.Context, address, shown string, narrow url.Values) (rows []capture, withheld string, err error) {
	narrow.Set("output", "json")
	narrow.Set("fl", "timestamp,original,digest")
	question := cdxBase + "?" + narrow.Encode() + "&url="
	r, err := a.get(ctx, question+url.QueryEscape(address), question+shown, listAnswer)
	if err != nil {
		return nil, "", err
	}
	switch r.status {
	case 200:
	case 403:
		withheld = "the Wayback Machine does not show what it captured of this address"
		if said := r.header.Get("x-archive-wayback-runtime-error"); said != "" {
			withheld += "; it says: " + clip(said[strings.LastIndex(said, ": ")+1:])
		}
		a.tracef("< %s: 403, it does not show what it captured of this address", a.host)
		return nil, withheld, nil
	default:
		return nil, "", a.refused(r)
	}
	var table [][]text
	if err := a.decode(r, &table); err != nil {
		return nil, "", err
	}
	if len(table) == 0 {
		return nil, "", nil
	}
	column := map[text]int{}
	for i, name := range table[0] {
		column[name] = i
	}
	at, atOK := column["timestamp"]
	from, fromOK := column["original"]
	digest, digestOK := column["digest"]
	if !atOK || !fromOK || !digestOK {
		a.tracef("< %s: 200, but not the list of captures that was asked for", a.host)
		return nil, "", a.unreadable(r.body)
	}
	for _, row := range table[1:] {
		if len(row) != len(table[0]) {
			continue // the index ends some answers with rows of its own
		}
		c := capture{time: string(row[at]), address: string(row[from])}
		if !validStamp(c.time) || !validAddress(c.address) {
			continue
		}
		// A SHA-1 in base32 is 32 characters; the oldest rows of the index hold other things.
		if len(row[digest]) == 32 {
			if name, err := sdk.NameFromBase32("sha1", string(row[digest])); err == nil && isHex(name.Value, 20) {
				c.sha1 = name.Value
			}
		}
		rows = append(rows, c)
	}
	return rows, "", nil
}

// captureSighting states what the index says about one capture.
func (a *ask) captureSighting(at, address, sha1 string) sdk.Sighting {
	s := sdk.Sighting{Locator: captureBase + at + asCaptured + address, Title: titleOf(address), Holder: waybackHost}
	if seen, err := time.Parse(stamp, at); err == nil {
		// The archive fetched the address itself at that moment: a date it witnessed.
		if s.Born = a.net.plausible(seen); !s.Born.IsZero() {
			s.BornWitnessed = true
		}
	}
	if sha1 != "" {
		s.Names, s.Proof = []sdk.Name{{Scheme: "sha1", Value: sha1}}, sdk.Asserted
	}
	return s
}

// captureOf takes a capture's locator apart into its time and the address captured.
func captureOf(locator string) (at, address string, ok bool) {
	rest, ok := strings.CutPrefix(locator, captureBase)
	if !ok {
		return "", "", false
	}
	at, address, ok = strings.Cut(rest, asCaptured)
	return at, address, ok && validStamp(at) && validAddress(address)
}

// validStamp reports whether text is the time of a capture.
func validStamp(text string) bool {
	if len(text) != len(stamp) || strings.Trim(text, "0123456789") != "" {
		return false
	}
	_, err := time.Parse(stamp, text)
	return err == nil
}

// validAddress reports whether text can be the address of a capture: a web address without
// anything that would break the locator it becomes part of.
func validAddress(text string) bool {
	if len(text) > maxAddress || !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool { return r <= 0x20 || r == 0x7f || r == '#' }) {
		return false
	}
	_, err := webURL(text)
	return err == nil
}

// when renders the time of a capture for people.
func when(at string) string {
	seen, err := time.Parse(stamp, at)
	if err != nil {
		return at
	}
	return seen.Format("2006-01-02 15:04:05") + " UTC"
}

// titleOf names a capture after the file its address ends in, or after the host.
func titleOf(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	if name := path.Base(u.Path); name != "." && name != "/" {
		return clip(strings.ToValidUTF8(name, "�"))
	}
	return u.Host
}

// webURL parses an address and accepts it only if it is one on the web.
func webURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || !utf8.ValidString(u.Host) {
		return nil, errNotWeb
	}
	return u, nil
}

var errNotWeb = errors.New("not a web address (http or https)")

// shownLink renders a link for a trace or an error. A link the user gave may carry a login
// or a signed token, so only what cannot be one is shown: no user, no password, no
// fragment, and a mark where parameters were left out.
func shownLink(u *url.URL) string {
	shown := (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String()
	if u.RawQuery != "" {
		shown += "?…"
	}
	return shown
}
