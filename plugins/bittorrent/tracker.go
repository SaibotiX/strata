package bittorrent

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

// A tracker introduces the peers of a torrent to each other, and counts them. It can be
// asked for the counts alone, a "scrape" (BEP 48):
//
//	GET <the announce address with "scrape" for "announce">?info_hash=<20 bytes, each as %xx>&info_hash=..
//	200  d5:filesd20:<infohash>d8:completei734e10:downloadedi4e10:incompletei16eeee
//	     complete: the peers that have all of the torrent; incomplete: those still fetching
//	     a torrent the tracker does not know is left out of "files"
//	     some add 4:name<the torrent's name>, some 5:flagsd20:min_request_intervali900ee
//	200  d14:failure reason<n>:<words>e: the tracker refuses
//
// strata sends nothing else. It never announces: an announce is how a peer joins a
// torrent, and it would put the user's address on the list every other peer is handed.
// A scrape without an infohash is never sent either: some trackers answer it with
// everything they know.
//
// What a count is worth: a tracker counts what peers tell it, and a public one takes any
// infohash from anybody. So "3 peers have all of it" is the tracker's word on what its
// peers said of themselves, about a torrent that is named by its content. Under an
// infohash only the file's own bytes and name give, that counts as a copy.
var trackerKind = sdk.SourceKind{
	Kind: "tracker",
	Name: "Tracker",
	Summary: "A server that knows the people sharing a torrent and says how many of them have all of it. strata " +
		"asks for that number alone and never joins a torrent. It asks about the torrents your file would be if " +
		"a usual program had made one of it under its name, and about the torrents of magnet links you give. " +
		"None is built in: add the trackers you choose. A tracker's address begins https://, http:// or udp://, and each is asked in its own way; over http and udp, anyone " +
		"on the way can read what is asked. A tracker that is on is also asked in the background, when strata " +
		"checks your files again. A private tracker may turn away a program it does not know, or hold it against " +
		"your account: over http strata says that it is strata.",
	Fields: []sdk.Field{{
		Key: "address", Label: "Announce address", Kind: sdk.Text, Required: true,
		Help: "The tracker's address as a torrent names it, like https://tracker.example.org/announce or udp://tracker.example.org:1337/announce.",
	}},
	// No tracker ships: which one strata asks is the user's to choose and enter.
}

const (
	// maxScrape is the most infohashes one request asks a tracker about. Each costs 71
	// bytes of the address, so a request stays under 3 kB, which every server takes.
	maxScrape = 40
	// scrapeLimit is the most read of a scrape: forty torrents take a few kilobytes even
	// where a tracker adds their names.
	scrapeLimit = 256 << 10
	// maxConfirm is how often in one survey a tracker is asked again about one torrent
	// alone before a copy is called gone (see askTracker).
	maxConfirm = 3
	// longestInterval bounds the time a tracker can ask for between two questions about
	// a torrent, so that a faulty or hostile answer cannot keep a copy "there" for good.
	longestInterval = 2 * time.Hour
)

// tracker is a tracker row, read.
type tracker struct {
	row    sdk.Source
	host   string // host, and port if the address has one, in lower case
	scrape string // the scrape address, with whatever the user's address carries
	shown  string // the scrape address as it may be shown: without a key in its path or parameters
	secret []string
	// udp says the row is a UDP tracker (trackerudp.go): host is then where packets go,
	// with its port, and nothing else of the address is used.
	udp bool
}

// readTracker reads the address of a tracker row into the address of its scrape. The
// convention (BEP 48): the last part of the path starts with "announce", and "scrape" in
// its place is where a scrape goes; a tracker whose address has no such part offers none.
// An address that begins udp:// is a UDP tracker's (trackerudp.go).
func readTracker(row sdk.Source) (tracker, error) {
	typed := strings.TrimSpace(row.Values["address"])
	if typed == "" {
		return tracker{}, fmt.Errorf("%w: the row has no address", sdk.ErrNotReady)
	}
	u, err := url.Parse(typed)
	switch {
	case err != nil || u.Hostname() == "" || !utf8.ValidString(u.Host):
		return tracker{}, fmt.Errorf("%w: the address of the row is not a tracker's address; it starts with http:// "+
			"or https:// and ends in /announce", sdk.ErrNotReady)
	case strings.EqualFold(u.Scheme, "udp"):
		return readUDPTracker(row, u.Hostname(), u.Port())
	case u.Scheme != "http" && u.Scheme != "https":
		return tracker{}, fmt.Errorf("%w: the address of the row starts with %s://; strata asks trackers over http, https "+
			"and udp only", sdk.ErrNotReady, tidy(u.Scheme, 16))
	}
	slash := strings.LastIndexByte(u.Path, '/')
	last := u.Path[slash+1:]
	switch {
	case strings.HasPrefix(last, "announce"):
		last = "scrape" + strings.TrimPrefix(last, "announce")
	case strings.HasPrefix(last, "scrape"):
	default:
		return tracker{}, fmt.Errorf("%w: the address of the row does not end in /announce: a tracker is asked at the "+
			"address made from that one, and this address leads to none", sdk.ErrNotReady)
	}
	// One host has one spelling: in requests, in what is shown and in a copy's memo.
	u.Host = strings.ToLower(u.Host)
	t := tracker{row: row, host: u.Host}
	folder := u.Path[:slash+1]
	u.Path, u.RawPath, u.Fragment, u.RawFragment = folder+last, "", "", ""
	t.scrape = u.String()
	// A path of more than its last part is where private trackers put an account's key,
	// and parameters and a login are the other places: none of them is shown.
	t.shown = u.Scheme + "://" + t.host + "/" + last
	t.secret = []string{t.scrape}
	if folder != "/" && folder != "" {
		t.shown = u.Scheme + "://" + t.host + "/…/" + last
		t.secret = append(t.secret, u.EscapedPath())
	}
	if u.RawQuery != "" {
		t.secret = append(t.secret, u.RawQuery)
	}
	if u.User != nil {
		t.secret = append(t.secret, u.User.String())
	}
	return t, nil
}

// answer is what a tracker said about one torrent.
type answer struct {
	listed     bool // the tracker knows the torrent
	complete   int  // the peers that have all of it
	incomplete int  // the peers still fetching it
	name       string
	at         time.Time // when the tracker said so
	until      time.Time // until when it wants no further question about this torrent
	// open says that "not listed" is no "not known" yet: the answer was about several
	// torrents and listed fewer than two, as a server answers that read one of them only.
	open bool
}

// askTracker asks one tracker about every torrent of one survey, in one request, and
// reports what it said.
//
//   - A torrent with a peer that has all of it is a copy.
//   - A guess or a link the tracker does not know, or knows without such a peer, is
//     nothing to report: the same bytes are another torrent under every other way of making
//     one, and a tracker knows the torrents announced to it and no others. It is never
//     Nothing.
//   - A copy this tracker showed before, now unknown to it or without such a peer, is
//     Gone: the tracker says that nobody there has all of it. A tracker that was asked
//     about several torrents and listed fewer than two may have read one of them only (a
//     server that keeps one value of a repeated parameter does): before a copy it left
//     out is called gone, it is asked about that torrent alone. Where the tracker wants
//     time between two questions about a torrent, that second question waits for it: the
//     copy is left open until then.
func (n *network) askTracker(ctx context.Context, out sdk.Sink, row sdk.Source, mine []question, known *shelf) error {
	t, err := readTracker(row)
	if err != nil {
		return err
	}
	var ask []question
	elsewhere := 0
	for _, q := range mine {
		if q.known != nil && !shownAt(q.known, t.host) {
			// Another server showed that copy when the row had another address.
			q.known = nil
			if !q.own && q.via == "" {
				elsewhere++
				continue
			}
		}
		ask = append(ask, q)
	}
	if elsewhere > 0 {
		sdk.Tracef(out, "%s: %d known %s left alone: the row had another address when it showed %s.", t.host,
			elsewhere, plural(elsewhere, "copy is", "copies are"), plural(elsewhere, "it", "them"))
	}
	if len(ask) > maxScrape {
		sdk.Tracef(out, "%s: %d torrents are not asked about: one request asks about %d at most.", t.host, len(ask)-maxScrape, maxScrape)
		ask = ask[:maxScrape]
	}
	if len(ask) == 0 {
		return nil
	}

	now := n.host.Now()
	kept := n.recall(out, t)
	answers := map[infohash]answer{}
	var due []infohash
	for _, q := range ask {
		switch a, heard := kept[q.hash]; {
		case heard && a.until.After(now):
			answers[q.hash] = a
			sdk.Tracef(out, "%s is not asked about %s again: it wants %s between two questions, and said at %s: %s.", t.host,
				q.hash, a.until.Sub(a.at), a.at.UTC().Format("15:04 UTC"), a.words())
		case heard && q.known != nil:
			// The time it wanted is over, and its last answer left the copy open: this
			// torrent is asked about alone, below.
			answers[q.hash] = a
		default:
			due = append(due, q.hash)
		}
	}
	if len(due) > 0 {
		said, err := n.scrape(ctx, out, t, due)
		if err != nil {
			return err
		}
		// Whether the tracker read every torrent of the request: it listed two of them,
		// or was asked about one.
		listed := 0
		for _, a := range said {
			if a.listed {
				listed++
			}
		}
		for hash, a := range said {
			a.open = !a.listed && len(due) >= 2 && listed < 2
			said[hash], answers[hash] = a, a
		}
		n.remember(out, t, said)
	}
	confirmed := 0
	// quiet: a torrent it never showed, which it does not know or nobody has all of.
	// said: it reported a copy, or one gone.
	quiet, said := false, false
	for _, q := range ask {
		a := answers[q.hash]
		if q.known != nil && a.open {
			if wait := a.until.Sub(n.host.Now()); wait > 0 {
				sdk.Tracef(out, "%s: whether the copy under %s is gone is left open: it was not listed, the tracker may not have "+
					"read every torrent of the request, and it wants %s between two questions about a torrent. It is asked about "+
					"that one alone once that time is over.", t.host, q.hash, a.until.Sub(a.at))
				continue
			}
			if confirmed == maxConfirm {
				sdk.Tracef(out, "%s: whether the copy under %s is gone is left open: it was not listed, and the tracker "+
					"may not have read every torrent of the request.", t.host, q.hash)
				continue
			}
			confirmed++
			sdk.Tracef(out, "%s did not list %s in an answer that listed fewer than two of several torrents, so it may have read "+
				"one of them only: it is asked about %s alone before the copy there is called gone.", t.host, q.hash, q.hash)
			again, err := n.scrape(ctx, out, t, []infohash{q.hash})
			if err != nil {
				sdk.Tracef(out, "%s: whether the copy under %s is gone is left open: asked about it alone, the tracker did not answer.", t.host, q.hash)
				continue
			}
			n.remember(out, t, again)
			a = again[q.hash]
		}
		switch {
		case a.complete > 0:
			known.found(sdk.Sighting{Source: row.ID, Locator: q.hash.locator(), Via: q.via, Title: a.name,
				Copies: a.complete, Names: q.hash.name(), Proof: sdk.Addressed, Memo: memoOf(t.host)}, q.own)
			said = true
		case q.known != nil:
			out.Gone(row.ID, q.hash.locator())
			said = true
		default:
			quiet = true
		}
	}
	if quiet && !said && len(due) > 0 {
		// It was asked in this call and showed no copy, which is no "no" about the file.
		// What is only repeated within the time it wants is no answer of this call.
		sdk.Unsure(out, row.ID)
	}
	return nil
}

// words says an answer in a few words.
func (a answer) words() string {
	switch {
	case !a.listed:
		return "not known there"
	case a.complete == 0:
		return fmt.Sprintf("nobody has all of it, %d %s fetching it", a.incomplete, plural(a.incomplete, "peer is", "peers are"))
	}
	return fmt.Sprintf("%d %s all of it, %d more %s fetching it", a.complete, plural(a.complete, "peer has", "peers have"),
		a.incomplete, plural(a.incomplete, "is", "are"))
}

// scrape asks a tracker about torrents in one request and returns what it said about
// each. A torrent the answer leaves out is one the tracker does not know: its answer says
// so with listed unset. What the answer says about torrents nobody asked about is not
// read.
func (n *network) scrape(ctx context.Context, out sdk.Sink, t tracker, hashes []infohash) (map[infohash]answer, error) {
	if t.udp {
		return n.scrapeUDP(ctx, out, t, hashes)
	}
	// What is sent holds each infohash as 20 escaped bytes behind whatever the address
	// carries; what is shown holds it in hexadecimal, and three dots for what was typed.
	q := request{row: t.row, host: t.host, target: t.scrape + "?", shown: t.shown + "?", secrets: t.secret, limit: scrapeLimit}
	if strings.Contains(t.scrape, "?") {
		q.target, q.shown = t.scrape+"&", t.shown+"?…&"
	}
	for i, hash := range hashes {
		if i > 0 {
			q.target, q.shown = q.target+"&", q.shown+"&"
		}
		q.target, q.shown = q.target+"info_hash="+escaped(hash), q.shown+"info_hash="+hash.String()
	}
	r, err := n.get(ctx, out, q)
	if err != nil {
		return nil, err
	}
	body, bencoded := decode(r.body)
	reason := ""
	if bencoded == nil && body.kind == 'd' {
		reason = tidy(body.dict["failure reason"].text, 200)
	}
	files := body.dict["files"]
	switch {
	case reason != "":
		// Trackers send their refusal under any status: BEP 3 has it under 200.
		sdk.Tracef(out, "< %s: %d, it refuses: %q", t.host, r.status, reason)
		return nil, fmt.Errorf("%s refuses the question: %q", t.host, reason)
	case r.status == 404:
		sdk.Tracef(out, "< %s: 404", t.host)
		return nil, fmt.Errorf("%s answered 404 (there is nothing at this address): it may not tell how many have a "+
			"torrent, which is all strata asks a tracker", t.host)
	case r.status != 200:
		return nil, n.refusal(out, q, r, "")
	case bencoded != nil || files.kind != 'd':
		sdk.Tracef(out, "< %s: 200, but not what a tracker answers", t.host)
		if strings.HasPrefix(strings.TrimSpace(string(r.body[:min(len(r.body), 64)])), "<") {
			return nil, fmt.Errorf("%s answered with a web page instead of a tracker's answer: the address may not be a tracker's", t.host)
		}
		return nil, fmt.Errorf("%s answered something strata cannot read: the address may not be a tracker's", t.host)
	}
	now := n.host.Now()
	interval := seconds(body.dict["flags"].dict["min_request_interval"].num, longestInterval)
	said := map[infohash]answer{}
	for _, hash := range hashes {
		a := answer{at: now, until: now.Add(interval)}
		if entry, known := files.dict[string(hash[:])]; known && entry.kind == 'd' {
			a.listed = true
			a.complete, a.incomplete = count(entry.dict["complete"]), count(entry.dict["incomplete"])
			a.name = tidy(entry.dict["name"].text, 200)
		}
		said[hash] = a
		sdk.Tracef(out, "< %s: %s: %s", t.host, hash, a.words())
	}
	if interval > 0 {
		sdk.Tracef(out, "< %s: it wants %s between two questions", t.host, interval)
	}
	return said, nil
}

// escaped writes an infohash as a tracker reads it: its 20 bytes, each as %xx.
func escaped(h infohash) string {
	const digits = "0123456789ABCDEF"
	text := make([]byte, 0, 3*len(h))
	for _, b := range h {
		text = append(text, '%', digits[b>>4], digits[b&15])
	}
	return string(text)
}

// count reads a number of peers from an answer: never negative, and never more than fits.
func count(v value) int {
	if v.kind != 'i' {
		return 0
	}
	return int(min(max(v.num, 0), 1<<31-1))
}

// nobodys is the infohash Check asks a tracker about: twenty zero bytes, which every
// strata asks alike and which says nothing about any file. A scrape about a torrent the
// tracker may not know is what every survey sends.
var nobodys infohash

// checkTracker asks a tracker about one infohash that is no file's. Whatever it knows of
// it, a tracker's answer shows that the address is one that can be asked.
func (n *network) checkTracker(ctx context.Context, out sdk.Sink, row sdk.Source) error {
	t, err := readTracker(row)
	if err != nil {
		return err
	}
	if t.udp {
		return n.checkUDP(ctx, out, t)
	}
	if _, err := n.scrape(ctx, out, t, []infohash{nobodys}); err != nil {
		return err
	}
	sdk.Tracef(out, "%s answers as a tracker does. It was asked about an infohash of twenty zero bytes, which is no file's.", t.host)
	return nil
}
