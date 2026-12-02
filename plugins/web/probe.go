package web

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"mime"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// memo is what a re-check remembers about a copy between surveys, kept in Sighting.Memo as
// JSON. Both parts only save requests; a copy without a memo is re-checked just as well.
type memo struct {
	// ETag is the holder's strong entity tag. Sent back, it lets the holder answer
	// "unchanged" without working out size and digests again.
	ETag string `json:"etag,omitempty"`
	// Get says the holder refused HEAD or answered it wrongly, so that the next re-check
	// starts with the request that worked.
	Get bool `json:"get,omitempty"`
}

func readMemo(text string) memo {
	var m memo
	if text == "" || json.Unmarshal([]byte(text), &m) != nil {
		return memo{} // no memo, or not one strata wrote: ask as if for the first time
	}
	if !usable(m.ETag) {
		m.ETag = ""
	}
	return m
}

func (m memo) String() string {
	if m == (memo{}) {
		return ""
	}
	text, err := json.Marshal(m)
	if err != nil {
		return "" // cannot happen for two plain fields; without a memo the re-check still works
	}
	return string(text)
}

// usable reports whether an entity tag can be sent back to learn that the bytes are
// unchanged. Only a strong tag says that (RFC 9110 section 8.8.1), and only visible ASCII
// is safe to copy from an answer into a request.
func usable(etag string) bool {
	if etag == "" || len(etag) > 256 || strings.HasPrefix(etag, "W/") || strings.HasPrefix(etag, "w/") {
		return false
	}
	for i := 0; i < len(etag); i++ {
		if etag[i] < 0x21 || etag[i] > 0x7e {
			return false
		}
	}
	return true
}

// seen is what the holder of one address said about the copy there.
type seen struct {
	gone      bool // no such copy: 404 or 410, in answer to a GET
	unchanged bool // still the copy the memo's entity tag names: 304
	size      int64
	born      time.Time
	names     []sdk.Name
	title     string // the file name the holder gives
	holder    string
	memo      memo
}

// wishes are the request fields that ask a holder for the digest of the whole file in its
// own bytes: RFC 9530 for the servers of today, RFC 3230 for those before. Without a
// content coding, size and digest are those of the file and not of a compressed form.
var wishes = map[string]string{
	"Accept-Encoding":  "identity",
	"Want-Repr-Digest": "sha-256=10, sha-512=5, sha=3, md5=1",
	"Want-Digest":      "sha-256, sha-512;q=0.8, sha;q=0.5, md5;q=0.3",
}

// probe asks the holder of one address about the copy there, without fetching it: a HEAD
// with digest wishes. Where a holder refuses HEAD or denies the copy, a GET for the first
// byte alone follows, because some servers answer HEAD with an error for a file they serve,
// and strata must not call a copy gone on the word of such a server.
func (n *network) probe(ctx context.Context, out sdk.Sink, target string, m memo) (seen, error) {
	u, err := webURL(target)
	if err != nil {
		return seen{}, err
	}
	header := maps.Clone(wishes)
	if m.ETag != "" {
		header["If-None-Match"] = m.ETag
	}
	method, shown := "HEAD", shownLink(u)
	if m.Get {
		method = "GET"
	}
	for {
		if method == "GET" && header["Range"] == "" {
			header["Range"] = "bytes=0-0"
			shown += " (first byte only)"
		}
		res, err := n.fetch(ctx, out, shown, sdk.Request{Method: method, URL: target, Header: header})
		if err != nil {
			return seen{}, err
		}
		res.Body.Close() // never read: strata asks for metadata, not for content
		host := hostOf(res.URL)
		if host != hostOf(target) {
			host += " (redirected from " + hostOf(target) + ")"
		}
		switch {
		case res.Status == 200, res.Status == 206, res.Status == 416 && method == "GET":
			s := n.facts(res)
			s.memo.Get = method == "GET"
			sdk.Tracef(out, "< %s: %d, %s", host, res.Status, s.describe(res))
			return s, nil
		case res.Status == 304 && m.ETag != "":
			sdk.Tracef(out, "< %s: 304, unchanged since the last check", host)
			return seen{unchanged: true}, nil
		case (res.Status == 404 || res.Status == 410) && method == "GET":
			sdk.Tracef(out, "< %s: %d, gone", host, res.Status)
			return seen{gone: true}, nil
		case res.Status == 404 || res.Status == 410:
			sdk.Tracef(out, "< %s: %d to HEAD; asking with GET before calling the copy gone", host, res.Status)
			method = "GET"
		case method == "HEAD" && (res.Status == 405 || res.Status == 501):
			sdk.Tracef(out, "< %s: %d, HEAD is not accepted here; asking for the first byte instead", host, res.Status)
			method = "GET"
		default:
			return seen{}, n.refusal(out, hostOf(res.URL), res.Status, res.Header)
		}
	}
}

// facts reads what an answer says about the copy.
func (n *network) facts(res *sdk.Response) seen {
	s := seen{
		holder: holderOf(res.URL),
		born:   n.plausible(httpDate(res.Header.Get("Last-Modified"))),
		title:  fileName(res.Header.Get("Content-Disposition")),
	}
	if etag := res.Header.Get("ETag"); usable(etag) {
		s.memo.ETag = etag
	}
	if coded(res) {
		return s // size and digests would be those of the coded bytes, not of the file
	}
	s.names = asserted(res.Header, res.Status != 200)
	if res.Status == 200 {
		s.size = count(res.Header.Get("Content-Length"))
	} else if unit, total, ok := strings.Cut(res.Header.Get("Content-Range"), "/"); ok && strings.HasPrefix(strings.ToLower(strings.TrimSpace(unit)), "bytes") {
		s.size = count(total) // 206 and 416 give the full size after the slash
	}
	return s
}

// coded reports whether the answer describes the file in a content coding, although none
// was asked for.
func coded(res *sdk.Response) bool {
	coding := strings.ToLower(strings.TrimSpace(res.Header.Get("Content-Encoding")))
	return coding != "" && coding != "identity"
}

// describe says for the trace what the holder told about the copy.
func (s seen) describe(res *sdk.Response) string {
	if coded(res) {
		return "but in a content coding nobody asked for: size and digests say nothing about the file"
	}
	said := "size not given"
	if s.size > 0 {
		said = strconv.FormatInt(s.size, 10) + " bytes"
	}
	if !s.born.IsZero() {
		said += ", last changed " + s.born.Format("2006-01-02")
	}
	if len(s.names) > 0 {
		schemes := make([]string, len(s.names))
		for i, name := range s.names {
			schemes[i] = name.Scheme
		}
		said += ", says its " + strings.Join(schemes, ", ")
	}
	return said
}

// sighting turns what the holder said into the sighting of the copy at locator. The title
// is the file name the holder gives, else the title strata had, else the end of the path.
func (s seen) sighting(locator, title string) sdk.Sighting {
	found := sdk.Sighting{Locator: locator, Title: title, Size: s.size, Born: s.born, Holder: s.holder,
		Copies: 1, Names: s.names, Memo: s.memo.String()}
	if s.title != "" {
		found.Title = s.title
	} else if u, err := url.Parse(locator); err == nil && title == "" {
		found.Title = readable(path.Base(u.Path))
		if found.Title == "." || found.Title == "/" {
			found.Title = u.Host
		}
	}
	if len(s.names) > 0 {
		found.Proof = sdk.Asserted
	}
	return found
}

// recheck asks the holder of a copy strata knows of whether it is still there, and reports
// the answer under the identity the copy came with. It says whether the holder settled
// it: the copy is found or gone.
func (n *network) recheck(ctx context.Context, out sdk.Sink, k sdk.Sighting) (settled bool) {
	if ctx.Err() != nil {
		return false // cut short: the copy stays unasked, which is not a failure of its holder
	}
	s, err := n.probe(ctx, out, k.Locator, readMemo(k.Memo))
	switch {
	case err != nil:
		out.Failed(k.Source, fmt.Errorf("%s: %w", shownLocator(k.Locator), err))
		return false
	case s.gone:
		out.Gone(k.Source, k.Locator)
	case s.unchanged:
		out.Found(k) // the holder vouches that what it said last time still holds
	default:
		found := s.sighting(k.Locator, k.Title)
		found.Source = k.Source
		out.Found(found)
	}
	return true
}

// shownLocator renders a known copy's locator for an error, whatever it holds.
func shownLocator(locator string) string {
	if u, err := webURL(locator); err == nil {
		return shownLink(u)
	}
	const most = 60
	if len(locator) > most {
		locator = locator[:most] + "…"
	}
	return strconv.Quote(readable(locator))
}

// fileName returns the file name of a Content-Disposition field (RFC 6266), without any
// folder a server may have put in front.
func fileName(disposition string) string {
	if disposition == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(disposition)
	if err != nil {
		return ""
	}
	name := params["filename"]
	return readable(strings.TrimSpace(name[strings.LastIndexAny(name, `/\`)+1:]))
}

// count parses a size in bytes; 0 stands for unknown, as in a sighting.
func count(text string) int64 {
	size, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
	if err != nil || size < 0 {
		return 0
	}
	return size
}

// readable makes a string from a header field or an address valid UTF-8, as everything
// that leaves a plugin must be.
func readable(wire string) string { return strings.ToValidUTF8(wire, "\uFFFD") }

// plausible returns a birth date only if a copy on the web can have it: not before the web
// existed, not after now. Servers send the Unix epoch, build dates of zero and clocks that
// run ahead; none of them is a date anybody vouches for.
func (n *network) plausible(t time.Time) time.Time {
	if t.Before(webBorn) || t.After(n.host.Now()) {
		return time.Time{}
	}
	return t.UTC()
}
