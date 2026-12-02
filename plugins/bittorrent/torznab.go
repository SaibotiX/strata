package bittorrent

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
	"unicode"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

// Torznab is the search interface torrent indexers share, the form for torrents of the
// Newznab API of Usenet indexers (Torznab specification 1.3). Programs such as Prowlarr
// and Jackett speak it for the indexes behind them.
//
//	GET <address>/api?t=caps&apikey=<key>               <caps>: who answers, what can be searched
//	GET <address>/api?t=search&q=<words>&apikey=<key>   an RSS feed, one <item> for each torrent:
//	      <title>, <size>, <pubDate>, <guid>, and <torznab:attr name=".." value=".."/> for
//	      infohash, seeders, peers
//	<error code=".." description=".."/>                 a refusal in the body, under 200 (Newznab's
//	                                                    way) or 400 (Prowlarr, for a function it lacks)
//	401 with an empty body                               no key or a wrong one (Prowlarr)
//
// Prowlarr ignores "limit", so the plugin cuts; there is no "magneturl", the
// magnet link is the <guid>; <size> is made from a rounded number, so every size is
// approximate; <link> and <enclosure> are Prowlarr's own address with the key in it, and
// that address answers with a redirect to the magnet link, not with a torrent file.
//
// The key travels in the address of every request, so nothing of a request reaches a
// trace or an error but through indexer.request, which masks it. Of an item only the
// infohash, the title, the size, the date and the number of seeders are kept: never its
// <link> or <enclosure>, and of a magnet link the infohash alone.
var indexerKind = sdk.SourceKind{
	Kind: "indexer",
	Name: "Indexer (Torznab)",
	Summary: "A search service for torrents that speaks Torznab, as Prowlarr and Jackett do for the indexes you " +
		"set up in them. It is searched by your words, and for a file by the file's name, while that name may " +
		"be told. strata names no indexer: add one you have reason to trust. An indexer that is on is also " +
		"asked in the background, when strata checks your files again.",
	Fields: []sdk.Field{
		{Key: "address", Label: "Torznab address", Kind: sdk.Text, Required: true,
			Help: "The address the indexer gives for Torznab, like http://127.0.0.1:9696/1/api for the first indexer of a Prowlarr on this computer."},
		{Key: "key", Label: "API key", Kind: sdk.Secret,
			Help: "The key the indexer gives you; it is sent with every question and shown nowhere."},
	},
	// No default rows: an indexer is a server whose operator strata cannot vouch for and
	// whose index is other people's work.
}

const (
	// feedLimit is the most read of a search answer: a generous bound for a page of
	// items, most of whose bytes are download addresses that are not kept.
	feedLimit = 8 << 20
	// capsLimit is the most read of an indexer's capabilities: Prowlarr lists every
	// category of its indexes there.
	capsLimit = 2 << 20
	// pageSize is how many items are asked for; the specification's own example of an
	// indexer's maximum, and Prowlarr's.
	pageSize = 100
	// defaultShare is how many copies one indexer may report where the core names no
	// limit.
	defaultShare = 50
)

// indexer is an indexer row, read.
type indexer struct {
	row   sdk.Source
	host  string     // host, and port if the address has one, in lower case
	api   string     // the address of its API, ending in /api, without parameters
	typed url.Values // parameters the user typed into the address: sent, never shown
	key   string
}

// readIndexer reads an indexer row. People paste the address with and without the /api
// at its end, and sometimes with the key in it.
func readIndexer(row sdk.Source) (indexer, error) {
	typed := strings.TrimSpace(row.Values["address"])
	if typed == "" {
		return indexer{}, fmt.Errorf("%w: the row has no address", sdk.ErrNotReady)
	}
	if !strings.Contains(typed, "://") {
		typed = "https://" + typed
	}
	u, err := url.Parse(typed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || !utf8.ValidString(u.Host) {
		return indexer{}, fmt.Errorf("%w: the address of the row is not a web address (http://… or https://…)", sdk.ErrNotReady)
	}
	path := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(path, "/api") {
		path += "/api"
	}
	// One host has one spelling: in requests, in what is shown and in a copy's memo.
	x := indexer{row: row, host: strings.ToLower(u.Host), typed: u.Query(), key: strings.TrimSpace(row.Values["key"])}
	x.api = (&url.URL{Scheme: u.Scheme, Host: x.host, Path: path}).String()
	if x.key == "" {
		x.key = x.typed.Get("apikey")
	}
	x.typed.Del("apikey")
	return x, nil
}

// request makes the request for one function of the API: what is sent, and what may be
// shown of it, where the key is three dots and what the user typed behind the address is
// left out.
func (x indexer) request(params url.Values, limit int) request {
	sent := url.Values{}
	for key, values := range x.typed {
		sent[key] = values
	}
	for key, values := range params {
		sent[key] = values
	}
	q := request{row: x.row, host: x.host, limit: limit, shown: x.api + "?" + params.Encode()}
	if x.key != "" {
		sent.Set("apikey", x.key)
		q.shown += "&apikey=…"
		q.secrets = append(q.secrets, x.key, url.QueryEscape(x.key))
	}
	if typed := x.typed.Encode(); typed != "" {
		q.secrets = append(q.secrets, typed)
	}
	q.target = x.api + "?" + sent.Encode()
	q.secrets = append([]string{q.target}, q.secrets...)
	return q
}

// call makes one request to an indexer and returns the body of its answer, which starts
// with the XML element root. An answer that reports an error is that error.
func (n *network) call(ctx context.Context, out sdk.Sink, x indexer, root string, params url.Values, limit int) ([]byte, error) {
	q := x.request(params, limit)
	r, err := n.get(ctx, out, q)
	if err != nil {
		return nil, err
	}
	start, malformed := firstElement(r.body)
	refused := malformed == nil && start.Name.Local == "error"
	switch {
	case (r.status == 401 || r.status == 403) && x.key == "":
		// strata gave no key, so none was refused: the row lacks a setting.
		sdk.Tracef(out, "< %s: %d", x.host, r.status)
		return nil, fmt.Errorf("%w: %s answered %d and wants an API key: enter the key it gives you in the row", sdk.ErrNotReady, x.host, r.status)
	case r.status == 401 || r.status == 403:
		sdk.Tracef(out, "< %s: %d", x.host, r.status)
		return nil, fmt.Errorf("%w: %s does not accept the API key of the row (it answered %d)", sdk.ErrAuth, x.host, r.status)
	case r.status == 429 || (r.status == 503 && r.header.Get("Retry-After") != ""):
		return nil, n.refusal(out, q, r, "")
	case refused:
		// An error in the body, under whatever status: Newznab has it under 200, and
		// Prowlarr sends one under 400.
	case r.status == 404:
		sdk.Tracef(out, "< %s: 404", x.host)
		return nil, fmt.Errorf("%w: there is no Torznab API at %s (it answered 404); the indexer's own page shows its Torznab address", sdk.ErrNotReady, x.api)
	case r.status != 200:
		return nil, n.refusal(out, q, r, "")
	case malformed != nil || start.Name.Local != root:
		sdk.Tracef(out, "< %s: 200, but not what a Torznab indexer answers", x.host)
		return nil, fmt.Errorf("%s does not answer like a Torznab indexer: the address may not be that of its API", x.host)
	default:
		return r.body, nil
	}
	code, description := 0, ""
	for _, attr := range start.Attr {
		switch attr.Name.Local {
		case "code":
			code, _ = strconv.Atoi(attr.Value)
		case "description":
			description = tidy(attr.Value, 200)
		}
	}
	// An indexer may repeat the request in its words: the key is taken out of them.
	said := q.hide(fmt.Errorf("%s says: %s (code %d)", x.host, strconv.Quote(description), code))
	sdk.Tracef(out, "< %s: %d with an error: %v", x.host, r.status, said)
	// Section 5 of the Newznab specification, which Torznab keeps: 100 to 199 are about
	// the account, 203 is a function the indexer does not have, 500 and 501 are its limits
	// on requests and downloads.
	switch {
	case 100 <= code && code < 200:
		return nil, fmt.Errorf("%w: %v", sdk.ErrAuth, said)
	case code == 500 || code == 501:
		n.rest(out, q, 0)
		return nil, sdk.Busy(0, "%v", said)
	case code == 203:
		return nil, fmt.Errorf("%w: %v", sdk.ErrUnsupported, said)
	}
	return nil, said
}

// decoder reads XML as indexers write it: feeds with a stray "&" or an undeclared
// namespace are common. Text is UTF-8 by the specification; Latin-1 is read too, and
// anything else is refused rather than guessed at.
func decoder(body []byte) *xml.Decoder {
	d := xml.NewDecoder(bytes.NewReader(body))
	d.Strict = false
	d.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		switch strings.ToLower(charset) {
		case "utf-8", "utf8", "us-ascii", "ascii":
			return input, nil
		case "iso-8859-1", "latin1", "latin-1":
			raw, err := io.ReadAll(input)
			if err != nil {
				return nil, err
			}
			runes := make([]rune, len(raw))
			for i, b := range raw {
				runes[i] = rune(b)
			}
			return strings.NewReader(string(runes)), nil
		}
		return nil, fmt.Errorf("the character set %q is not one strata reads", charset)
	}
	return d
}

// firstElement returns the element an XML document starts with.
func firstElement(body []byte) (xml.StartElement, error) {
	d := decoder(body)
	for {
		token, err := d.Token()
		if err != nil {
			return xml.StartElement{}, err
		}
		if start, isStart := token.(xml.StartElement); isStart {
			return start, nil
		}
	}
}

// feed is the RSS an indexer answers a search with. Its extra elements live in a
// namespace of their own, which sloppy feeds declare wrongly or not at all, so they are
// matched by their local name.
type feed struct {
	Items []struct {
		Title     string `xml:"title"`
		GUID      string `xml:"guid"`
		Published string `xml:"pubDate"`
		Size      string `xml:"size"`
		Link      string `xml:"link"`
		Enclosure struct {
			URL    string `xml:"url,attr"`
			Length string `xml:"length,attr"`
		} `xml:"enclosure"`
		Attrs []struct {
			Name  string `xml:"name,attr"`
			Value string `xml:"value,attr"`
		} `xml:"attr"`
	} `xml:"channel>item"`
}

// item is one torrent of an indexer's answer, as far as strata keeps it.
type item struct {
	hash    infohash
	title   string
	size    int64 // 0 when the indexer does not say
	born    time.Time
	seeders int
	counted bool // the indexer says how many seeders there are
}

// search asks an indexer for torrents by words and returns the items that name their
// torrent, each infohash once.
func (n *network) search(ctx context.Context, out sdk.Sink, x indexer, words string) ([]item, error) {
	body, err := n.call(ctx, out, x, "rss", url.Values{
		"t": {"search"}, "q": {words}, "limit": {strconv.Itoa(pageSize)}, "extended": {"1"}}, feedLimit)
	if err != nil {
		return nil, err
	}
	var f feed
	if err := decoder(body).Decode(&f); err != nil {
		sdk.Tracef(out, "< %s: 200, but the list of torrents cannot be read", x.host)
		return nil, fmt.Errorf("%s answered a search with a list strata cannot read", x.host)
	}
	now := n.host.Now()
	var items []item
	seen := map[infohash]bool{}
	nameless := 0
	for _, entry := range f.Items {
		it := item{title: tidy(entry.Title, 300)}
		it.size, _ = strconv.ParseInt(strings.TrimSpace(entry.Size), 10, 64)
		if it.size <= 0 {
			it.size, _ = strconv.ParseInt(strings.TrimSpace(entry.Enclosure.Length), 10, 64)
		}
		// The first of these that names a torrent does: the attribute made for it, then
		// the places a magnet link is put. Of a link only the infohash is read.
		named := false
		name := func(text string, read func(string) (infohash, error)) {
			if hash, err := read(strings.TrimSpace(text)); err == nil && !named {
				it.hash, named = hash, true
			}
		}
		for _, attr := range entry.Attrs {
			value := strings.TrimSpace(attr.Value)
			switch strings.ToLower(attr.Name) {
			case "infohash":
				name(value, parseHex)
			case "magneturl":
				name(value, parseMagnet)
			case "seeders":
				if seeders, err := strconv.Atoi(value); err == nil {
					it.seeders, it.counted = max(seeders, 0), true
				}
			case "size":
				if size, err := strconv.ParseInt(value, 10, 64); err == nil && size > 0 {
					it.size = size
				}
			}
		}
		name(entry.GUID, parseMagnet)
		name(entry.Enclosure.URL, parseMagnet)
		name(entry.Link, parseMagnet)
		if it.size < 0 {
			it.size = 0
		}
		// When the index listed the torrent: no later than this it existed. A date in the
		// future vouches for nothing.
		if at, dated := parseDate(entry.Published); dated && !at.After(now.Add(24*time.Hour)) {
			it.born = at
		}
		switch {
		case !named:
			nameless++
		case !seen[it.hash]:
			seen[it.hash] = true
			items = append(items, it)
		}
	}
	line := fmt.Sprintf("< %s: %d %s", x.host, len(items), plural(len(items), "torrent", "torrents"))
	if nameless > 0 {
		line += fmt.Sprintf("; %d more %s left out, listed without an infohash", nameless, plural(nameless, "is", "are"))
	}
	out.Trace(line)
	return items, nil
}

// parseDate reads the date of an item: RFC 822 as RSS writes it, in its common forms.
func parseDate(text string) (time.Time, bool) {
	text = strings.TrimSpace(text)
	for _, layout := range []string{time.RFC1123Z, time.RFC1123, "Mon, 2 Jan 2006 15:04:05 -0700", "2 Jan 2006 15:04:05 -0700", time.RFC3339} {
		if at, err := time.Parse(layout, text); err == nil {
			return at.UTC(), true
		}
	}
	return time.Time{}, false
}

// sighting is a torrent as an indexer lists it. The index states the infohash, so the
// name is asserted; the date is the index's claim; the size is approximate, because
// indexers may round it and none says whether it does.
func (x indexer) sighting(it item) sdk.Sighting {
	return sdk.Sighting{Source: x.row.ID, Locator: it.hash.locator(), Title: it.title, Size: it.size, SizeApprox: it.size > 0,
		Born: it.born, Copies: it.seeders, Names: it.hash.name(), Proof: sdk.Asserted, Memo: memoOf(x.host)}
}

// byWords searches one indexer by words and reports the torrents somebody has all of.
// A torrent listed with no seeder is not reported: nobody has the file, and a copy cannot
// say "no holders".
func (n *network) byWords(ctx context.Context, out sdk.Sink, row sdk.Source, words string, share int) error {
	x, err := readIndexer(row)
	if err != nil {
		return err
	}
	items, err := n.search(ctx, out, x, words)
	if err != nil {
		return err
	}
	if share <= 0 {
		share = defaultShare
	}
	shown, unseeded := 0, 0
	for _, it := range items {
		switch {
		case it.counted && it.seeders == 0:
			unseeded++
		case shown < share:
			shown++
			out.Found(x.sighting(it))
		}
	}
	x.summary(out, len(items), shown, unseeded, 0)
	return nil
}

// candidates asks one indexer for torrents under the file's name, as it is written: an
// index may find a name only so, and nothing for its words apart.
//
// What is reported of the answer:
//   - a torrent whose infohash is one of the file's guesses: the core sees that it is the
//     file;
//   - a torrent this row showed before for this file;
//   - a torrent that is called what the file is called and whose size does not speak
//     against it: likely the file in a torrent made another way, shown as a match by name;
//   - nothing else: an index answers a name with whatever resembles it.
//
// A copy this row showed before that is now listed without a seeder is Gone: the index
// says nobody has it. One the answer does not list is not spoken of: a search is no list
// of what is there.
func (n *network) candidates(ctx context.Context, out sdk.Sink, row sdk.Source, f sdk.File, label string, guesses map[infohash]bool, owned []question, share int, known *shelf) error {
	x, err := readIndexer(row)
	if err != nil {
		return err
	}
	items, err := n.search(ctx, out, x, label)
	if err != nil {
		return err
	}
	before := map[infohash]bool{}
	for _, q := range owned {
		if shownAt(q.known, x.host) {
			before[q.hash] = true
		}
	}
	if share <= 0 {
		share = defaultShare
	}
	shown, unseeded, others := 0, 0, 0
	gone := false // whether a copy it showed before was reported gone
	for _, it := range items {
		mine := guesses[it.hash] || before[it.hash]
		switch {
		case it.counted && it.seeders == 0:
			unseeded++
			if before[it.hash] {
				out.Gone(row.ID, it.hash.locator())
				gone = true
			}
		case mine || (shown < share && fits(label, f.Size, it)):
			shown++
			known.found(x.sighting(it), guesses[it.hash])
		default:
			others++
		}
		delete(before, it.hash)
	}
	x.summary(out, len(items), shown, unseeded, others)
	if unlisted := len(before); unlisted > 0 {
		sdk.Tracef(out, "%s: %d %s this indexer showed before %s not in this answer. A search is no list of what is there, so nothing is said of %s.",
			x.host, unlisted, plural(unlisted, "copy", "copies"), plural(unlisted, "is", "are"), plural(unlisted, "it", "them"))
	}
	if shown == 0 && !gone {
		sdk.Unsure(out, row.ID) // searched by the file's name, and no copy to show: an index proves nothing
	}
	return nil
}

// summary says what became of the items of an answer, where not all of them are copies.
func (x indexer) summary(out sdk.Sink, listed, shown, unseeded, others int) {
	if listed == shown {
		return
	}
	parts := []string{fmt.Sprintf("%d shown", shown)}
	if unseeded > 0 {
		parts = append(parts, fmt.Sprintf("%d left out because nobody has all of %s", unseeded, plural(unseeded, "it", "them")))
	}
	if others > 0 {
		parts = append(parts, fmt.Sprintf("%d left out as other things by name or size", others))
	}
	if rest := listed - shown - unseeded - others; rest > 0 {
		parts = append(parts, fmt.Sprintf("%d more than strata shows of one indexer", rest))
	}
	sdk.Tracef(out, "%s: of %d %s, %s.", x.host, listed, plural(listed, "torrent", "torrents"), enumerate(parts))
}

// fits reports whether an item may be the file in a torrent strata has no guess for: it
// is called what the file is called, with or without the file's ending, whatever stands
// between the words; and where both sizes are known they are no further apart than
// rounding explains. An index may write a size with one decimal of its unit, which
// moves it by up to a twentieth; a sixteenth is allowed.
func fits(label string, size int64, it item) bool {
	title := words(it.title)
	if title != words(label) && title != words(stem(label)) {
		return false
	}
	if size <= 0 || it.size <= 0 {
		return true
	}
	return max(size-it.size, it.size-size) <= size/16
}

// stem is a file name without its ending, where it has one of up to five letters or
// digits.
func stem(label string) string {
	dot := strings.LastIndexByte(label, '.')
	if dot <= 0 || len(label)-dot > 6 || strings.IndexFunc(label[dot+1:], func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) >= 0 {
		return label
	}
	return label[:dot]
}

// words is a name as its letters and digits alone, in lower case, a space between runs:
// what is the same in "example-2023.11.01-x86_64.iso" and "Example 2023.11.01 x86 64
// ISO", which an index may call one file.
func words(name string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}), " ")
}

// capabilities is the answer to t=caps.
type capabilities struct {
	Server struct {
		Title string `xml:"title,attr"`
	} `xml:"server"`
	Search struct {
		Available string `xml:"available,attr"`
	} `xml:"searching>search"`
}

// checkIndexer asks an indexer what it can do: the one question of the API that searches
// nothing. Prowlarr answers it only with the key, so it shows that the key is taken too.
func (n *network) checkIndexer(ctx context.Context, out sdk.Sink, row sdk.Source) error {
	x, err := readIndexer(row)
	if err != nil {
		return err
	}
	body, err := n.call(ctx, out, x, "caps", url.Values{"t": {"caps"}}, capsLimit)
	if err != nil {
		return err
	}
	var caps capabilities
	if err := decoder(body).Decode(&caps); err != nil {
		sdk.Tracef(out, "< %s: 200, but its capabilities cannot be read", x.host)
		return errors.New(x.host + " answered with capabilities strata cannot read")
	}
	who := tidy(caps.Server.Title, 80)
	if who == "" {
		who = "an indexer that does not say its name"
	}
	if available := strings.ToLower(strings.TrimSpace(caps.Search.Available)); available != "yes" {
		sdk.Tracef(out, "< %s: %s; it does not say that it can be searched by words", x.host, who)
		return fmt.Errorf("%w: %s answers as a Torznab indexer (%s) and does not offer a search by words, which is all strata asks of one",
			sdk.ErrUnsupported, x.host, who)
	}
	sdk.Tracef(out, "< %s: %s; it can be searched by words", x.host, who)
	return nil
}
