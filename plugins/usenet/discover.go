package usenet

// Finding posts without an indexer: NNTP has no search, but a server lists the headers of
// a group by article number (overview.go). strata reads the newest headers of the groups
// the user names and looks through them itself, so the server learns which groups are
// read and never what is looked for.
//
// A window of the newest headers is kept per server and group (kept.go). A later question
// fetches only what arrived since, so surveying a whole library reads each header once and
// not once per file, also when strata was stopped in between.

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

// overviewWindow is how many of a group's newest headers strata looks through. In a busy
// binaries group that is minutes of posts, in a quiet group months.
const overviewWindow = 5000

// window is the newest headers of one group as one server numbers them: every header the
// server listed with a number from from to high.
type window struct {
	from, high int64
	articles   []article // by number, at most overviewWindow
	at         time.Time // when it was stored
}

// turn returns what a call holds while it brings one listing up to date, so that two
// questions of one run of strata do not both read it from the server.
func (n *network) turn(key string) chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	turn := n.turns[key]
	if turn == nil {
		turn = make(chan struct{}, 1)
		n.turns[key] = turn
	}
	return turn
}

// newest brings the window of a group up to date over an open conversation and returns its
// articles, and whether the server carries the group at all.
//
// What was kept of the group is believed only as far as the server still agrees with it:
// the newest article kept that the server can be asked for by its number is listed again,
// at the cost of one line, and must be the same article. So a server that numbers anew is
// told apart, and so is a listing that rubbish stands in for. An article that was only
// removed looks the same, and costs the reading of the whole window once.
//
// A server may show less than it did: a provider's machines are not equally far, and the
// next question meets another one. Where the article at its highest number is still the
// one kept, the question is answered from what was kept and nothing is read; where the
// server knows none of the numbers kept, it numbers anew.
func (n *network) newest(s *session, group string) (articles []article, carried bool, err error) {
	turn := n.turn(windowKey(s.srv, group))
	select {
	case turn <- struct{}{}:
		defer func() { <-turn }()
	case <-s.root.Done():
		return nil, false, context.Cause(s.root)
	}

	low, high, carried, err := s.group(group)
	if err != nil {
		return nil, false, err
	}
	w := n.recallWindow(s, group)
	if !carried || high < low || high == 0 { // an empty group is shown in three ways (RFC 3977 section 6.1.1)
		if w.high > 0 {
			n.forgetWindow(s, group)
		}
		return nil, carried, nil
	}
	oldest := max(low, high-overviewWindow+1, 1) // article numbers begin at 1 (section 6)
	// held is what was kept and still counts: the headers numbered from covered to
	// w.high. Nothing kept, or nothing of it left, is the empty span below oldest.
	var held []article
	covered := max(w.from, oldest)
	anchor := -1 // the newest of held that the server can be asked for by its number
	for _, a := range w.articles {
		if a.number >= covered {
			held = append(held, a)
			if a.number <= high {
				anchor = len(held) - 1
			}
		}
	}
	behind := w.high > high // the server shows less than it did
	if w.high < covered || (behind && anchor < 0) {
		held, anchor, behind = nil, -1, false
		covered, w.high = oldest, oldest-1
	}
	changed := len(held) != len(w.articles)

	var fresh []article
	if w.high < high || behind {
		from := w.high + 1
		if anchor >= 0 {
			from = held[anchor].number
		}
		if fresh, err = s.list(group, from, high); err != nil {
			return nil, true, err
		}
		switch {
		case anchor < 0:
		case len(fresh) == 0 || fresh[0].number != held[anchor].number || fresh[0].id != held[anchor].id:
			s.got(fmt.Sprintf("(article %d is no longer what strata kept of %s: its headers are read anew)", held[anchor].number, group))
			held, covered = nil, held[anchor].number
		case behind:
			s.got(fmt.Sprintf("(less of %s is shown than before, under the same numbers: 0 new headers, %d looked through)", group, len(held)))
			return held, true, nil
		default:
			fresh = fresh[1:]
		}
		changed = true
	}
	var older []article
	if oldest < covered { // the listing was kept without its oldest headers, or is read anew
		if older, err = s.list(group, oldest, covered-1); err != nil {
			return nil, true, err
		}
		changed = true
	}
	articles = append(append(older, held...), fresh...)
	// A listing nothing changed in is stored again only to live on: once half its time is over.
	if changed || n.host.Now().Sub(w.at) > windowKept/2 {
		n.keepWindow(s, group, window{from: oldest, high: high, articles: articles})
	}
	s.got(fmt.Sprintf("(%d new headers, %d looked through)", len(older)+len(fresh), len(articles)))
	return articles, true, nil
}

// list reads the headers of the articles numbered from first to last in the selected group.
func (s *session) list(group string, first, last int64) ([]article, error) {
	listed := []article{}
	before := first - 1
	err := s.over(first, last, func(line []byte) error {
		a, ok := parseOverview(line)
		if !ok {
			return nil // a line that is no header line is passed over
		}
		// The numbers must lie in the range asked for and rise (section 8.3.2). A
		// server that sends others could repeat one article without end.
		if a.number <= before || a.number > last {
			return fmt.Errorf("%s lists the headers of %s out of order", s.srv.host, group)
		}
		before = a.number
		listed = append(listed, a)
		return nil
	})
	return listed, err
}

// cut is the failure of looking through groups when their share of the time ran out:
// done of the groups were looked through, and the posts they gave come with it. The
// server is not to blame by this alone. A busy group is long to list, and a plugin file
// computes slowly: it gets through fewer groups than the linked plugin. Where the time
// ended in the middle of a listing the conversation is lost as well.
type cut struct {
	error
	done, of int
}

func (e cut) Unwrap() error { return e.error }

// looked says in words how far the looking through got, for the trace.
func (e cut) looked() string {
	if e.done == 0 {
		return "not looked through"
	}
	return fmt.Sprintf("looked through in %d of its %d newsgroups", e.done, e.of)
}

// discover looks through the newest headers of every group for posts that want accepts,
// for no longer than scanPatience. carried says the server has at least one of the
// groups. Where the time runs out the error is a cut, and the posts are those of the
// groups looked through until then; what was listed is kept, so the next question begins
// with it.
//
// The groups are looked through in the order they are named, unless the last question
// ran out of time: then this one begins with the group that one stopped at, and goes
// round (kept.go). Without that, the groups named last would never be reached where more
// busy groups are named than fit, which is what a plugin file meets.
func (n *network) discover(s *session, groups []string, want func(text string, sub subject) bool) (posts []*post, carried bool, err error) {
	s.until = n.host.Now().Add(scanPatience)
	defer func() { s.until = time.Time{} }()
	first := n.beginAt(s, groups)
	if first > 0 {
		sdk.Tracef(s.out, "The last question got no further than %s: this one begins there.", groups[first])
	}
	for done := range groups {
		group := groups[(first+done)%len(groups)]
		articles, has, err := n.newest(s, group)
		if err != nil && s.overdue() {
			n.stoppedAt(s, group)
			return posts, carried, cut{err, done, len(groups)}
		}
		if err != nil {
			return nil, carried, err
		}
		carried = carried || has
		posts = append(posts, gather(articles, group, want)...)
	}
	if first > 0 {
		n.stoppedAt(s, "")
	}
	return posts, carried, nil
}

// wanted returns the test for posts that may be the file called label, and for the index
// of a PAR2 set that may describe it. A subject without a quoted file name is accepted if
// it has the label in it as a word of its own.
func wanted(label string) func(text string, sub subject) bool {
	return func(text string, sub subject) bool {
		if sub.name != "" {
			return strings.EqualFold(sub.name, label) || indexFor(sub.name, label)
		}
		return hasWord(text, label)
	}
}

// indexFor says name is the index file of a PAR2 set made for the file called label:
// "film.mkv.par2" or "film.par2" for "film.mkv". Volumes with recovery data are called
// "film.vol00+01.par2" and never match.
func indexFor(name, label string) bool {
	base, isPar2 := cutSuffixFold(name, ".par2")
	if !isPar2 || strings.EqualFold(name, label) {
		return false
	}
	stem := label
	if dot := strings.LastIndexByte(label, '.'); dot > 0 {
		stem = label[:dot]
	}
	return strings.EqualFold(base, label) || strings.EqualFold(base, stem)
}

func cutSuffixFold(text, suffix string) (string, bool) {
	if len(text) < len(suffix) || !strings.EqualFold(text[len(text)-len(suffix):], suffix) {
		return text, false
	}
	return text[:len(text)-len(suffix)], true
}

// hasWord says text contains word, in any case, with no letter or digit right beside it.
func hasWord(text, word string) bool {
	text, word = strings.ToLower(text), strings.ToLower(word)
	for from := 0; word != ""; {
		at := strings.Index(text[from:], word)
		if at < 0 {
			return false
		}
		start, end := from+at, from+at+len(word)
		before, _ := utf8.DecodeLastRuneInString(text[:start])
		after, _ := utf8.DecodeRuneInString(text[end:])
		if !alphanumeric(before) && !alphanumeric(after) {
			return true
		}
		from = start + 1
	}
	return false
}

func alphanumeric(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// matching returns the test for posts whose subject has every word of a question in it.
func matching(question string) func(text string, sub subject) bool {
	words := strings.Fields(strings.ToLower(question))
	return func(text string, sub subject) bool {
		text = strings.ToLower(text)
		for _, word := range words {
			if !strings.Contains(text, word) {
				return false
			}
		}
		return true
	}
}

// pair gives every post that may be the file its PAR2 index, if the same poster posted
// one, and returns the posts without the indexes.
func pair(posts []*post, label string) []*post {
	var files, indexes []*post
	for _, p := range posts {
		if indexFor(p.name, label) {
			indexes = append(indexes, p)
		} else {
			files = append(files, p)
		}
	}
	for _, p := range files {
		for _, index := range indexes {
			if index.poster == p.poster {
				p.par2 = index
				break
			}
		}
	}
	return files
}
