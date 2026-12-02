package usenet

// The Newznab API, the search interface of Usenet indexers (the Newznab API
// documentation, and its fuller form in the Torznab specification).
//
// Every function is a GET on <address>/api with a parameter t: caps, search, get. The
// answer is XML: an RSS feed of releases, or <error code=".." description=".."/> under
// HTTP status 200. The user's key travels in the address of every request and the answers
// carry download links with a personal token in them, so nothing of either reaches a
// trace, a sighting or an error.

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	feedLimit     = 8 << 20          // the most read of a search answer
	nzbLimit      = 32 << 20         // the most read of an NZB file
	pageSize      = 100              // releases asked for at once; indexers give no more
	fetchPatience = 20 * time.Second // for one request
	quietDefault  = 15 * time.Minute // how long a busy indexer is left alone when it names no time
	// allowanceDay is the time over which an indexer counts requests: the last 24 hours,
	// in nZEDb and in NNTmux.
	allowanceDay = 24 * time.Hour
)

// release is one item of an indexer's answer.
type release struct {
	guid  string // the indexer's id for it
	title string
	size  int64 // of all its articles together
	born  time.Time
	group string
}

// feed is the RSS an indexer answers a search with. Its extra elements live in a
// namespace of their own, which sloppy feeds declare wrongly or not at all, so they are
// matched by their local name.
type feed struct {
	Channel struct {
		Response struct {
			Total string `xml:"total,attr"`
		} `xml:"response"`
		Limits struct {
			Attrs []xml.Attr `xml:",any,attr"`
		} `xml:"apilimits"`
		Items []struct {
			Title     string `xml:"title"`
			GUID      string `xml:"guid"`
			Published string `xml:"pubDate"`
			Enclosure struct {
				Length string `xml:"length,attr"`
			} `xml:"enclosure"`
			Attrs []struct {
				Name  string `xml:"name,attr"`
				Value string `xml:"value,attr"`
			} `xml:"attr"`
		} `xml:"item"`
	} `xml:"channel"`
}

// capabilities is the answer to t=caps.
type capabilities struct {
	Server struct {
		Title   string `xml:"title,attr"`
		Version string `xml:"version,attr"`
	} `xml:"server"`
	Search struct {
		Available string `xml:"available,attr"`
	} `xml:"searching>search"`
}

// call makes one request to an indexer and returns the body of its answer with the name
// of the XML element it starts with. An answer that reports an error is that error.
//
// Every request to an indexer passes here, and so its wish for quiet holds for each: a
// search, the two questions of "Test it" and the fetching of an NZB file. An indexer that
// asked to be left alone, in this run of strata or an earlier one (kept.go), is not asked
// before its time, and the failure says for how much longer. What an answer says about
// being left alone is kept, whichever question it was the answer to.
func (n *network) call(ctx context.Context, x indexer, out sdk.Sink, limit int64, params url.Values) (root string, body []byte, err error) {
	if wait := n.quiet(x, out); wait > 0 {
		sdk.Tracef(out, "%s is not asked: it wanted to be left alone, for another %s.", x.name, wait)
		return "", nil, sdk.Busy(wait, "%s asked to be left alone for another %s", x.name, wait)
	}
	root, body, err = n.request(ctx, x, out, limit, params)
	if errors.Is(err, sdk.ErrBusy) && !errors.As(err, new(spent)) {
		wait, named := sdk.RetryAfter(err)
		if !named {
			wait = quietDefault
		}
		n.hush(x, wait, out)
	}
	return root, body, err
}

// spent is the answer of an indexer at which the user's downloads are used up (code 501).
// It is busy to whoever wanted the NZB file, and no wish for quiet: an indexer counts
// requests and downloads apart, and still answers a search.
type spent struct{ error }

func (e spent) Unwrap() error { return e.error }

// request sends one request to an indexer and judges the answer.
func (n *network) request(ctx context.Context, x indexer, out sdk.Sink, limit int64, params url.Values) (root string, body []byte, err error) {
	if x.key != "" {
		params.Set("apikey", x.key)
	}
	address := x.api + "?" + params.Encode()
	sdk.Tracef(out, "> %s: GET %s", x.name, x.mask(address))
	res, err := n.host.Fetch(ctx, sdk.Request{URL: address, Patience: fetchPatience})
	if err != nil {
		err = x.hide(err)
		sdk.Tracef(out, "< %s: %v", x.name, err)
		return "", nil, err
	}
	defer res.Body.Close()
	body, err = io.ReadAll(io.LimitReader(res.Body, limit+1))
	switch {
	case err != nil:
		err = x.hide(fmt.Errorf("%w: the answer of %s broke off (%v)", sdk.ErrUnreachable, x.name, err))
	case int64(len(body)) > limit:
		err = fmt.Errorf("%s sent more than the %d bytes strata reads of an answer", x.name, limit)
	default:
		root, err = x.read(res, body, n.host.Now())
	}
	if err != nil {
		sdk.Tracef(out, "< %s: %v", x.name, err)
		return "", nil, err
	}
	return root, body, nil
}

// read judges an answer: the HTTP status first, then an error the body may carry.
// apiElsewhere ends the answer to a wrong address. A website and its API are often two
// addresses, and people type the one they know: the website's.
const apiElsewhere = `its API may be at another address, often one that starts with "api."; the indexer's API page names it`

func (x indexer) read(res *sdk.Response, body []byte, now time.Time) (root string, err error) {
	switch {
	case res.Status == 429 || res.Status == 503:
		// NNTmux says both of its limits under HTTP 429, with the code in the body: the
		// downloads that are used up are no wish about requests, as below.
		code, description := x.refusal(body)
		if code == 501 {
			return "", spent{sdk.Busy(0, "%s says: %s", x.name, description)}
		}
		said := fmt.Sprintf("HTTP %d", res.Status)
		if description != "" {
			said += ": " + description
		}
		return "", sdk.Busy(retryAfter(res.Header.Get("Retry-After"), now), "%s asks strata to slow down (%s)", x.name, said)
	case res.Status == 401 || res.Status == 403:
		return "", fmt.Errorf("%w: %s does not accept the API key (HTTP %d)", sdk.ErrAuth, x.name, res.Status)
	case res.Status == 404:
		return "", fmt.Errorf("%w: there is no Newznab API at %s (HTTP 404); %s", sdk.ErrNotReady, x.api, apiElsewhere)
	case res.Status/100 != 2:
		return "", fmt.Errorf("%s answered HTTP %d", x.name, res.Status)
	}
	d := decoder(body)
	for {
		token, err := d.Token()
		if err != nil {
			return "", fmt.Errorf("%s does not answer like a Newznab indexer", x.name)
		}
		start, isStart := token.(xml.StartElement)
		if !isStart {
			continue
		}
		if start.Name.Local != "error" {
			return start.Name.Local, nil
		}
		code, description := x.said(start)
		// The ranges of the specification: 100 to 199 the account, 200 to 299 the call,
		// 300 to 399 the item. 500, the limit on requests, and 501, the one on downloads,
		// are in the copy nZEDb keeps (section 5) and are what NNTmux answers.
		switch {
		case 100 <= code && code < 200:
			return "", fmt.Errorf("%w: %s says: %s", sdk.ErrAuth, x.name, description)
		case code == 500:
			return "", sdk.Busy(0, "%s says: %s", x.name, description)
		case code == 501:
			return "", spent{sdk.Busy(0, "%s says: %s", x.name, description)}
		case code == 203:
			return "", fmt.Errorf("%w: %s does not offer this (%s)", sdk.ErrUnsupported, x.name, description)
		case code == 300:
			return "", fmt.Errorf("%w: %s", errUnlisted, description)
		default:
			return "", fmt.Errorf("%s answered: %s (code %d)", x.name, description, code)
		}
	}
}

// refusal returns the code and the words of the error an answer begins with, and 0 where
// it begins with anything else.
func (x indexer) refusal(body []byte) (code int, description string) {
	d := decoder(body)
	for {
		token, err := d.Token()
		if err != nil {
			return 0, ""
		}
		if start, isStart := token.(xml.StartElement); isStart {
			if start.Name.Local != "error" {
				return 0, ""
			}
			return x.said(start)
		}
	}
}

// said reads the code and the words of an error element.
func (x indexer) said(start xml.StartElement) (code int, description string) {
	for _, attr := range start.Attr {
		switch attr.Name.Local {
		case "code":
			code, _ = strconv.Atoi(attr.Value)
		case "description":
			description = shorten(x.mask(tidy(attr.Value)), 200) // masked first: cut short, half a key would stay
		}
	}
	return code, description
}

// errUnlisted says an indexer no longer lists a release.
var errUnlisted = errors.New("the indexer no longer lists this release")

func decoder(body []byte) *xml.Decoder {
	d := xml.NewDecoder(bytes.NewReader(body))
	d.Strict = false // feeds with a stray "&" or an undeclared namespace are common
	d.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		char := charsets[strings.ToLower(charset)]
		if char == nil {
			return nil, fmt.Errorf("the character set %q is not one strata reads", charset)
		}
		raw, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		return strings.NewReader(singleByte(raw, char)), nil
	}
	return d
}

// retryAfter reads a Retry-After field: seconds, or a date (RFC 9110 section 10.2.3).
func retryAfter(field string, now time.Time) time.Duration {
	field = strings.TrimSpace(field)
	if seconds, err := strconv.Atoi(field); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	if at, isDate := parseDate(field); isDate && at.After(now) {
		return at.Sub(now)
	}
	return 0
}

// search asks an indexer for releases by words, at most pageSize of them.
func (n *network) search(ctx context.Context, x indexer, out sdk.Sink, text string) ([]release, error) {
	now := n.host.Now()
	root, body, err := n.call(ctx, x, out, feedLimit, url.Values{
		"t": {"search"}, "q": {text}, "limit": {strconv.Itoa(pageSize)}, "extended": {"1"}})
	if err != nil {
		return nil, err
	}
	var f feed
	if root != "rss" || decoder(body).Decode(&f) != nil {
		err := fmt.Errorf("%s does not answer a search like a Newznab indexer", x.name)
		sdk.Tracef(out, "< %s: %v", x.name, err)
		return nil, err
	}
	// The indexer may say that the allowance is used up before it refuses a request
	// ("apilimits": the Newznab API documentation, SEARCH). Its attributes are written in lower
	// case there and by NNTmux, in mixed case by nZEDb. The servers count the requests of
	// the last 24 hours, so the next one is free a day after the oldest that still
	// counts, where the indexer says when that was; where it does not, it is left alone
	// as one that named no time.
	limits := map[string]string{}
	for _, attr := range f.Channel.Limits.Attrs {
		limits[strings.ToLower(attr.Name.Local)] = attr.Value
	}
	used, usedErr := strconv.Atoi(limits["apicurrent"])
	most, mostErr := strconv.Atoi(limits["apimax"])
	if usedErr == nil && mostErr == nil && most > 0 && used >= most {
		wait := quietDefault
		if oldest, dated := parseDate(limits["apioldesttime"]); dated && oldest.Add(allowanceDay).After(now) && !oldest.After(now) {
			wait = oldest.Add(allowanceDay).Sub(now)
		}
		n.hush(x, wait, out)
	}
	var releases []release
	for _, item := range f.Channel.Items {
		r := release{title: tidy(item.Title), guid: guidOf(item.GUID)}
		r.size, _ = strconv.ParseInt(strings.TrimSpace(item.Enclosure.Length), 10, 64)
		r.born, _ = parseDate(item.Published) // when the indexer listed it: no later than this it existed
		for _, attr := range item.Attrs {
			value := strings.TrimSpace(attr.Value)
			switch attr.Name {
			case "size":
				if size, err := strconv.ParseInt(value, 10, 64); err == nil {
					r.size = size
				}
			case "usenetdate":
				if posted, dated := parseDate(value); dated {
					r.born = posted
				}
			case "guid":
				if validGUID(value) {
					r.guid = value
				}
			case "group":
				r.group, _, _ = strings.Cut(tidy(value), ",")
			}
		}
		if r.size < 0 {
			r.size = 0
		}
		if r.born.After(now.Add(24 * time.Hour)) {
			r.born = time.Time{} // a date in the future vouches for nothing
		}
		if validGUID(r.guid) {
			releases = append(releases, r)
		}
	}
	sdk.Tracef(out, "< %s: %d releases%s", x.name, len(releases), ofTotal(f.Channel.Response.Total, len(releases)))
	return releases, nil
}

func ofTotal(total string, shown int) string {
	if n, err := strconv.Atoi(total); err == nil && n > shown {
		return " of " + strconv.Itoa(n)
	}
	return ""
}

// guidOf takes the id out of an item's guid: the element holds either the bare id or the
// address of the release's page, which ends in it.
func guidOf(text string) string {
	text = strings.TrimSpace(text)
	if u, err := url.Parse(text); err == nil && u.Scheme != "" && u.Host != "" {
		if id := u.Query().Get("id"); id != "" {
			return id
		}
		path := strings.TrimRight(u.Path, "/")
		return path[strings.LastIndexByte(path, '/')+1:]
	}
	return text
}

// sighting is a release as an indexer lists it: a name, an approximate size and a date.
// Which articles it consists of, and so whether any server still holds it, only its NZB
// file tells, and fetching that counts against the user's daily downloads.
func (r release) sighting(x indexer) sdk.Sighting {
	return sdk.Sighting{
		Source:     x.id,
		Locator:    releaseLocator(r.guid),
		Title:      r.title,
		Size:       r.size,
		SizeApprox: r.size > 0,
		Born:       r.born,
		Holder:     r.group,
		Handoff:    "NZB file from " + x.name + " (counts as one of your downloads there)",
	}
}

// mask removes the API key from text that is shown to people.
func (x indexer) mask(text string) string {
	if x.key == "" {
		return text
	}
	return strings.ReplaceAll(strings.ReplaceAll(text, url.QueryEscape(x.key), "***"), x.key, "***")
}

// hide returns err with the API key removed from its text, and the same class.
func (x indexer) hide(err error) error {
	if masked := x.mask(err.Error()); masked != err.Error() {
		return &discreet{text: masked, err: err}
	}
	return err
}

// discreet is an error whose text had a secret removed.
type discreet struct {
	text string
	err  error
}

func (e *discreet) Error() string { return e.text }
func (e *discreet) Unwrap() error { return e.err }
