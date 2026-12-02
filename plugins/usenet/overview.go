package usenet

// The header listing of a newsgroup (RFC 3977 section 8.3) and what its subject lines say.
// A file is posted as numbered articles whose subjects differ only in a counter, by the
// convention of the yEnc draft ("Subject Line Conventions"):
//
//	[comment] "file name" yEnc (part/parts) [size] [comment]
//
// gather puts those articles back together into posts.

import (
	"bytes"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// article is one line of a header listing.
type article struct {
	number  int64 // in its group, on the server that listed it
	subject string
	poster  string
	date    time.Time
	id      string // the Message-ID without its angle brackets
	bytes   int64  // the size the server gives, never exact (RFC 3977 section 8.1.1)
}

// parseOverview reads one line: number, subject, from, date, message-id, references, bytes
// and lines, separated by tabs. Trailing fields may be missing.
func parseOverview(line []byte) (article, bool) {
	fields := bytes.Split(line, []byte{'\t'})
	if len(fields) < 5 {
		return article{}, false
	}
	number, err := strconv.ParseInt(string(bytes.TrimSpace(fields[0])), 10, 64)
	id, isID := messageID(string(bytes.TrimSpace(fields[4])))
	if err != nil || number < 1 || !isID {
		return article{}, false
	}
	a := article{number: number, subject: headerText(fields[1]), poster: headerText(fields[2]), id: id}
	a.date, _ = parseDate(string(fields[3]))
	if len(fields) > 6 {
		if size, err := strconv.ParseInt(string(bytes.TrimSpace(fields[6])), 10, 64); err == nil && size > 0 {
			a.bytes = size
		}
	}
	return a, true
}

// messageID takes the angle brackets off a Message-ID and checks what is between them.
func messageID(text string) (string, bool) {
	if len(text) < 3 || text[0] != '<' || text[len(text)-1] != '>' {
		return "", false
	}
	id := text[1 : len(text)-1]
	return id, validID(id)
}

// validID says id can stand between angle brackets in a command: 1 to 248 printable ASCII
// characters without space or ">" (RFC 3977 section 3.6). Every Message-ID is checked with
// it before it is sent, whether it came from a server, a link or a memo.
func validID(id string) bool {
	if len(id) < 1 || len(id) > 248 {
		return false
	}
	for _, c := range []byte(id) {
		if c <= ' ' || c >= 0x7F || c == '>' {
			return false
		}
	}
	return true
}

// subject is what a subject line says about the article's place in a post.
type subject struct {
	name  string // the file name in double quotes; "" when there is none
	part  int    // 1 for an article that is a post of its own
	total int
	stem  string // the subject without the part number: equal for all parts of a post
}

var partCounter = regexp.MustCompile(`\((\d{1,7})/(\d{1,7})\)`)

func parseSubject(text string) subject {
	sub := subject{part: 1, total: 1, stem: text}
	// The last counter in round brackets numbers the parts; an earlier one, or one in
	// square brackets, numbers the files of a set.
	if all := partCounter.FindAllStringSubmatchIndex(text, -1); len(all) > 0 {
		m := all[len(all)-1]
		part, _ := strconv.Atoi(text[m[2]:m[3]])
		total, _ := strconv.Atoi(text[m[4]:m[5]])
		if 1 <= part && part <= total {
			sub.part, sub.total = part, total
			sub.stem = text[:m[2]] + text[m[3]:]
		}
	}
	if open := strings.IndexByte(text, '"'); open >= 0 {
		if length := strings.IndexByte(text[open+1:], '"'); length > 0 {
			sub.name = strings.TrimSpace(text[open+1 : open+1+length])
		}
	}
	return sub
}

// gather puts the articles that want accepts together into posts, newest first. The
// parts of a post share the poster and the subject apart from the part number. A post
// whose first part is not among the articles is left out: it could not be named.
func gather(articles []article, group string, want func(text string, sub subject) bool) []*post {
	posts := map[string]*post{}
	var order []*post
	for _, a := range articles {
		sub := parseSubject(a.subject)
		if !want(a.subject, sub) {
			continue
		}
		key := a.poster + "\x00" + sub.stem
		p := posts[key]
		if p == nil {
			p = &post{poster: a.poster, name: sub.name, total: sub.total, groups: []string{group}}
			posts[key] = p
			order = append(order, p)
		}
		if p.has(sub.part) {
			continue // posted twice under one subject: the first one counts
		}
		p.parts = append(p.parts, part{number: sub.part, id: a.id, bytes: a.bytes})
		if sub.part == 1 {
			p.subject, p.first = a.subject, a.number
		}
		if !a.date.IsZero() && (p.date.IsZero() || a.date.Before(p.date)) {
			p.date = a.date
		}
	}
	var whole []*post
	for _, p := range order {
		sort.Slice(p.parts, func(i, j int) bool { return p.parts[i].number < p.parts[j].number })
		if p.parts[0].number != 1 {
			continue
		}
		p.listed = len(p.parts) == p.total
		whole = append(whole, p)
	}
	sort.SliceStable(whole, func(i, j int) bool { return whole[i].first > whole[j].first })
	return whole
}
