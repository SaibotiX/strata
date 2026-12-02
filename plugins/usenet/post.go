package usenet

// A post is one file as it was posted: a set of articles, usually yEnc parts. It is what
// strata calls a copy on Usenet. This file holds its three written forms.
//
// Locator. "news:<Message-ID of the first article>" in the form of RFC 5538 section 4. It
// names the post on every server, so server row and locator together are one copy. A link
// the user supplies names one article and is checked as a post of that one article. A
// release an indexer lists is no post yet, since its articles are not known:
// "usenet:release/<the indexer's id for it>".
//
// Memo. What a re-check and a hand-off need, as JSON with one-letter keys (memo below):
// every article when that fits into sdk.MemoLimit, else a sample of sampleSize articles
// spread over the post. The core hands it back through the interface, so it is read as
// carefully as anything a stranger sent.

import (
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// sampleSize is how many articles of a post are asked for: the first, the last and others
// evenly between them. A provider that forgets a post forgets all of it, or nearly.
const sampleSize = 12

// part is one article of a post.
type part struct {
	number int // from 1; a link may name a later part, which then stands for its post
	id     string
	bytes  int64 // the article's size on a server; 0 when not known
}

// post is one file as posted.
type post struct {
	subject string // of the first article
	poster  string
	name    string // the file name the post gives itself
	groups  []string
	date    time.Time // the earliest date its articles carry
	total   int       // how many articles the post says it has
	parts   []part    // the articles strata knows, by number; parts[0] names the post
	listed  bool      // parts holds every article

	// What the post asserts about its bytes, read from small proofs (proof.go).
	size   int64  // of the file, exact; 0 when not known
	md5    string // lower-case hex, from a PAR2 file description
	crc    string // CRC-32, lower-case hex, from a yEnc trailer
	proved bool   // the proofs were read: they are not fetched again

	// What only matters while one question is being answered.
	par2    *post           // the index of a PAR2 set that may describe this file
	first   int64           // the first article's number in the group it was found in
	known   bool            // listed in File.Known: a copy strata showed before, or a lead
	via     string          // the user's link that led to the post, as it was given
	holders map[string]bool // server rows that showed it before
}

func (p *post) has(number int) bool {
	for _, known := range p.parts {
		if known.number == number {
			return true
		}
	}
	return false
}

// bare says that nothing but a Message-ID is known of the post: a link the user supplied.
func (p *post) bare() bool { return p.subject == "" && p.poster == "" }

// id is the Message-ID of the first article: the identity of the post.
func (p *post) id() string { return p.parts[0].id }

func (p *post) locator() string { return newsLocator(p.id()) }

// title is what people call the post.
func (p *post) title() string {
	if p.name != "" {
		return p.name
	}
	return p.subject
}

// encoded is the size of all articles together: the file with its encoding and headers
// around it. 0 when not every article or not every size is known.
func (p *post) encoded() int64 {
	if !p.listed {
		return 0
	}
	var sum int64
	for _, a := range p.parts {
		if a.bytes <= 0 {
			return 0
		}
		sum += a.bytes
	}
	return sum
}

// sample returns the Message-IDs to ask a server for.
func (p *post) sample() []string {
	picked := spread(p.parts)
	ids := make([]string, len(picked))
	for i, a := range picked {
		ids[i] = a.id
	}
	return ids
}

// spread picks at most sampleSize parts: the first, the last and others evenly between.
func spread(parts []part) []part {
	if len(parts) <= sampleSize {
		return parts
	}
	picked := make([]part, sampleSize)
	for i := range picked {
		picked[i] = parts[i*(len(parts)-1)/(sampleSize-1)]
	}
	return picked
}

// sighting is the post as one server holds it, at the time now.
func (p *post) sighting(srv server, now time.Time) sdk.Sighting {
	memo, whole := p.memo()
	s := sdk.Sighting{Source: srv.id, Locator: p.locator(), Via: p.via, Title: p.title(), Born: p.date,
		Holder: srv.host, Copies: 1, Memo: memo}
	if s.Born.After(now.Add(24 * time.Hour)) {
		s.Born = time.Time{} // an article dated in the future vouches for no date at all
	}
	if p.size > 0 {
		s.Size = p.size
	} else if encoded := p.encoded(); encoded > 0 {
		s.Size, s.SizeApprox = encoded, true
	}
	if p.md5 != "" {
		s.Names = append(s.Names, sdk.Name{Scheme: "md5", Value: p.md5})
	}
	if p.crc != "" {
		s.Names = append(s.Names, sdk.Name{Scheme: "crc32", Value: p.crc})
	}
	if len(s.Names) > 0 {
		s.Proof = sdk.Asserted // the poster says so, in the post itself
	}
	if whole && p.encoded() > 0 {
		s.Handoff = "NZB file" // made here from the articles in the memo: it costs nothing
	}
	return s
}

// memo is the stored form of a post.
type memo struct {
	V       int      `json:"v"`           // the version of this form: 1
	Subject string   `json:"s,omitempty"` // subject of the first article
	Poster  string   `json:"p,omitempty"`
	Date    int64    `json:"d,omitempty"` // seconds since 1970
	Groups  []string `json:"g,omitempty"`
	Name    string   `json:"n,omitempty"`
	Size    int64    `json:"z,omitempty"`
	MD5     string   `json:"m,omitempty"`
	CRC     string   `json:"c,omitempty"`
	Proved  bool     `json:"x,omitempty"`
	Total   int      `json:"t,omitempty"`
	IDs     []string `json:"i"`           // Message-IDs without angle brackets, the first article first
	Bytes   []int64  `json:"b,omitempty"` // their sizes, when every article is listed
	Numbers []int    `json:"q,omitempty"` // their part numbers, when only a sample is listed
}

// memo writes the post down: every article if that fits (whole), else a sample.
func (p *post) memo() (text string, whole bool) {
	m := memo{V: 1, Subject: clip(p.subject, 500), Poster: clip(p.poster, 200), Name: clip(p.name, 300),
		Size: p.size, MD5: p.md5, CRC: p.crc, Proved: p.proved, Total: p.total}
	if !p.date.IsZero() {
		m.Date = p.date.Unix()
	}
	for _, group := range p.groups {
		if len(m.Groups) < 4 {
			m.Groups = append(m.Groups, group)
		}
	}
	if p.listed {
		for _, a := range p.parts {
			m.IDs, m.Bytes = append(m.IDs, a.id), append(m.Bytes, a.bytes)
		}
		if text := m.write(); text != "" {
			return text, true
		}
		m.IDs, m.Bytes = nil, nil
	}
	for _, a := range spread(p.parts) {
		m.IDs, m.Numbers = append(m.IDs, a.id), append(m.Numbers, a.number)
	}
	return m.write(), false
}

// write returns the memo as text, or "" if it is longer than a memo may be. That cannot
// happen to a sample; and without a memo the locator still names the post.
func (m memo) write() string {
	var text strings.Builder
	encoder := json.NewEncoder(&text)
	encoder.SetEscapeHTML(false) // "<" and ">" are common in subjects and posters
	if err := encoder.Encode(m); err != nil || text.Len()-1 > sdk.MemoLimit {
		return ""
	}
	return strings.TrimSuffix(text.String(), "\n")
}

// clip cuts text to at most max bytes without splitting a character.
func clip(text string, max int) string {
	if len(text) <= max {
		return text
	}
	for max > 0 && text[max]&0xC0 == 0x80 {
		max--
	}
	return text[:max]
}

// readMemo rebuilds the post a memo describes, or returns nil when the memo is not one
// this plugin wrote for the article id.
func readMemo(text, id string) *post {
	if text == "" || len(text) > sdk.MemoLimit {
		return nil
	}
	var m memo
	if json.Unmarshal([]byte(text), &m) != nil || m.V != 1 || len(m.IDs) == 0 || m.IDs[0] != id {
		return nil
	}
	whole := len(m.Numbers) == 0
	if m.Total < len(m.IDs) || (whole && (m.Total != len(m.IDs) || len(m.Bytes) != len(m.IDs))) ||
		(!whole && len(m.Numbers) != len(m.IDs)) {
		return nil
	}
	p := &post{subject: tidy(m.Subject), poster: tidy(m.Poster), name: tidy(m.Name), total: m.Total,
		listed: whole, proved: m.Proved}
	for i, id := range m.IDs {
		a := part{number: i + 1, id: id}
		if whole {
			a.bytes = m.Bytes[i]
		} else {
			a.number = m.Numbers[i]
		}
		if !validID(id) || a.bytes < 0 || a.number < 1 || a.number > m.Total || (i > 0 && a.number <= p.parts[i-1].number) {
			return nil
		}
		p.parts = append(p.parts, a)
	}
	for _, group := range m.Groups {
		if validGroup(group) && len(p.groups) < 4 {
			p.groups = append(p.groups, group)
		}
	}
	if m.Date > 0 && m.Date < 1<<40 {
		p.date = time.Unix(m.Date, 0).UTC()
	}
	if m.Size > 0 {
		p.size = m.Size
	}
	if isHex(m.MD5, 32) {
		p.md5 = m.MD5
	}
	if isHex(m.CRC, 8) {
		p.crc = m.CRC
	}
	return p
}

// isHex says text is a digest of the given length in lower-case hexadecimal.
func isHex(text string, length int) bool {
	_, err := hex.DecodeString(text)
	return err == nil && len(text) == length && text == strings.ToLower(text)
}

// newsLocator writes the canonical locator of an article. RFC 5538 section 4 demands that
// "/", "?", "#", "[", "]" and "%" be percent-encoded and allows more: here everything is
// that RFC 3986 does not let stand in a URI as it is.
func newsLocator(id string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.WriteString("news:")
	for _, c := range []byte(id) {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9',
			strings.IndexByte("-._~!$&'()*+,;=:@", c) >= 0:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&15])
		}
	}
	return b.String()
}

// parseNews reads the Message-ID out of a news: link, with or without a server in it
// (RFC 5538 section 4). A link without "@" names a newsgroup, not an article.
func parseNews(link string) (id string, ok bool) {
	if len(link) < 5 || !strings.EqualFold(link[:5], "news:") {
		return "", false
	}
	rest := link[5:]
	if strings.HasPrefix(rest, "//") { // news://server/message-id
		_, after, found := strings.Cut(rest[2:], "/")
		if !found {
			return "", false
		}
		rest = after
	}
	if end := strings.IndexAny(rest, "?#"); end >= 0 {
		rest = rest[:end]
	}
	id, err := url.PathUnescape(rest)
	if err != nil {
		return "", false
	}
	if strings.HasPrefix(id, "<") && strings.HasSuffix(id, ">") { // pasted with its brackets
		id = id[1 : len(id)-1]
	}
	return id, strings.Contains(id, "@") && validID(id)
}

// numbered is an nntp: link: an article by its number in a group on one server (RFC 5538
// section 3). Only that server can say which article it is.
type numbered struct {
	link   string
	host   string
	group  string
	number int64
}

func parseNNTP(link string) (numbered, bool) {
	u, err := url.Parse(link)
	if err != nil || !strings.EqualFold(u.Scheme, "nntp") || u.Hostname() == "" {
		return numbered{}, false
	}
	group, number, found := strings.Cut(strings.Trim(u.Path, "/"), "/")
	n, err := strconv.ParseInt(number, 10, 64)
	if !found || err != nil || n < 1 || !validGroup(group) {
		return numbered{}, false
	}
	return numbered{link: link, host: u.Hostname(), group: group, number: n}, true
}

// releasePrefix starts the locator of a release as an indexer lists it.
const releasePrefix = "usenet:release/"

func releaseLocator(guid string) string { return releasePrefix + url.PathEscape(guid) }

func parseRelease(locator string) (guid string, ok bool) {
	rest, isRelease := strings.CutPrefix(locator, releasePrefix)
	if !isRelease {
		return "", false
	}
	guid, err := url.PathUnescape(rest)
	return guid, err == nil && validGUID(guid)
}

// validGUID says guid can be an indexer's id of a release: short and on one line.
func validGUID(guid string) bool {
	if guid == "" || len(guid) > 200 {
		return false
	}
	for _, r := range guid {
		if r < 0x20 || r == 0x7F {
			return false
		}
	}
	return true
}
