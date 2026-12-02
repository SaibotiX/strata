package gemini

// A search capsule: a Gemini server that takes words as the query of /search and answers
// with a Gemini page whose link lines are the results. This file asks one and reads its
// page.
//
// TLGS and Kennedy write a result alike, as a link line whose text ends in a note in
// parentheses that begins with the media type:
//
//	=> gemini://capsule.example/a.gmi A title (text/gemini, 13KB)               TLGS
//	=> gemini://capsule.example/a.gmi 3. A title (text/gemini • 46 Lines • 1.82 KB)  Kennedy
//	=> gemini://capsule.example/a.pdf 4. a.pdf (application/pdf)                Kennedy, a file
//
// That note is what tells a result from the links a capsule frames its page with (its own
// menu, an archive's copy, the next page), which have none. A capsule that writes its
// results another way shows none here.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// capsule is a row whose address was accepted.
type capsule struct {
	row sdk.Source
	t   target
}

// result is one result of a capsule's page.
type result struct {
	at    address
	title string
	size  int64 // 0 where the capsule states none
}

// maxResults is the most results read from one page, far more than a search capsule shows.
const maxResults = 100

// search asks one capsule for words and returns the results of the first page of its
// answer. Further pages are not read: a page is what a person would look at, and each is
// one more request to a small server.
func (c *call) search(row capsule, words string) ([]result, error) {
	at, err := searchAt(row.t, words)
	if err != nil {
		return nil, err
	}
	r, body, from, err := c.ask(at, true)
	if err != nil {
		return nil, err
	}
	switch {
	case r.kind() == 2:
	case r.kind() == 1:
		return nil, fmt.Errorf("%s asks for the words once more (%s): its search did not take them", from.t.name(), r.said())
	case r.status == statusNotFound:
		return nil, fmt.Errorf("%w: %s has no search at %s (%s); is it a search capsule?", sdk.ErrNotReady, from.t.name(), searchPath, r.said())
	default:
		return nil, fmt.Errorf("%s %s", from.t.name(), r.refusal())
	}
	page, err := r.text(body)
	if err != nil {
		sdk.Tracef(c.out, "< %s: %s, %d bytes", from.t.name(), r.said(), len(body))
		return nil, fmt.Errorf("%s %v", from.t.name(), err)
	}
	found, unread := results(page)
	note := ""
	if unread > 0 {
		note = fmt.Sprintf(", %d more with an address strata cannot ask", unread)
	}
	sdk.Tracef(c.out, "< %s: %s, %d bytes: results on the first page %d%s; further pages are not read",
		from.t.name(), r.said(), len(body), len(found), note)
	return found, nil
}

var (
	// noted reads the note a result's text ends in: a media type, then what else the
	// capsule says of the result.
	noted = regexp.MustCompile(`^(.*?)\s*\(([A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+)((?:\s*[,•][^()]*)?)\)$`)
	// sized reads a size as the capsules write one: "13KB", "1.82 KB", "161.10 KB".
	sized = regexp.MustCompile(`(?i)^([0-9]+(?:\.[0-9]+)?)\s*(B|KB|MB|GB|KiB|MiB|GiB)$`)
	// numbered reads the rank Kennedy writes before a title: "3. ".
	numbered = regexp.MustCompile(`^([0-9]{1,6})\. `)
)

// results reads a page of results: the link lines whose text ends in a note with a media
// type, in the order of the page. unread counts those whose address cannot be asked (a
// host in other letters than ASCII, another kind of address).
func results(page string) (found []result, unread int) {
	pre := false
	for _, line := range strings.Split(page, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "```") {
			pre = !pre // preformatted text: nothing in it is a link
			continue
		}
		if pre || !strings.HasPrefix(line, "=>") {
			continue
		}
		link, text := strings.TrimLeft(line[2:], " \t"), ""
		if cut := strings.IndexAny(link, " \t"); cut >= 0 {
			link, text = link[:cut], link[cut:]
		}
		m := noted.FindStringSubmatch(strings.TrimSpace(text))
		if m == nil || !strings.Contains(link, "://") {
			continue // a link of the capsule's frame
		}
		at, err := readAddress(link)
		if err != nil {
			unread++
			continue
		}
		if len(found) == maxResults {
			break
		}
		found = append(found, result{at: at, title: clean(m[1], 200), size: stated(m[3])})
	}
	unnumber(found)
	return found, unread
}

// stated reads the size out of what follows the media type in a result's note, and 0
// where none is stated. "KB" is read as a thousand bytes, which is what TLGS means by it
// (its page divides by 1000); Kennedy means 1024, so its sizes read 2 % low. A size is the
// index's memory of a crawl, rounded: strata marks it as approximate.
//
// "1KB" after a comma, as TLGS writes its note, states nothing: TLGS prints at least 1KB,
// and books size 0 for every file that is no text, whose body it never fetches. So that
// note stands beside every such file and every small page alike.
func stated(note string) int64 {
	tlgs := strings.HasPrefix(strings.TrimSpace(note), ",")
	for _, part := range strings.FieldsFunc(note, func(r rune) bool { return r == ',' || r == '•' }) {
		m := sized.FindStringSubmatch(strings.TrimSpace(part))
		if m == nil {
			continue
		}
		if tlgs && strings.EqualFold(strings.TrimSpace(part), "1KB") {
			return 0
		}
		number, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			continue
		}
		unit := map[string]float64{"b": 1, "kb": 1e3, "mb": 1e6, "gb": 1e9, "kib": 1 << 10, "mib": 1 << 20, "gib": 1 << 30}[strings.ToLower(m[2])]
		if bytes := number * unit; bytes >= 1 && bytes < 1<<50 {
			return int64(bytes)
		}
	}
	return 0
}

// unnumber takes the rank off the titles of a page whose results are numbered one after
// the other, as Kennedy's are: "1. ", "2. " and so on. A page where only some titles
// begin with a number keeps them: there the number is the title's own.
func unnumber(found []result) {
	first := 0
	for i, r := range found {
		m := numbered.FindStringSubmatch(r.title)
		if m == nil {
			return
		}
		rank, _ := strconv.Atoi(m[1])
		if i == 0 {
			first = rank
		}
		if rank != first+i {
			return
		}
	}
	for i := range found {
		found[i].title = numbered.ReplaceAllString(found[i].title, "")
	}
}

// sighting is a result as a copy the row reports: what the capsule's index says, which is
// an address, a title and sometimes a rough size. Gemini has no hash, so there is no name.
func (r result) sighting(row sdk.Source) sdk.Sighting {
	title := r.title
	if title == "" {
		title = clean(r.at.file(), 200)
	}
	return sdk.Sighting{Source: row.ID, Locator: r.at.String(), Title: title, Size: r.size, SizeApprox: r.size > 0, Holder: r.at.t.name()}
}
