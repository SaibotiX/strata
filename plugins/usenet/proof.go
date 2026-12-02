package usenet

// What a post asserts about its own bytes. Usenet cannot be asked by hash, but most posts
// say something the core can compare with a file's passport, in an article small enough to
// read without fetching the file:
//
//   - the last yEnc part: the file's exact size and name, and in many trailers the CRC-32
//     of the whole file (yenc.go);
//   - the index of a PAR2 set posted beside it: the file's MD5 and exact size (par2.go).
//
// Both are the poster's word, and are reported as such. An article of one Message-ID is the
// same on every server, so what was read once holds for every copy of the post: it is
// noted in the post's memo and kept through the host (kept.go), and not read again.

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	proofLimit = 1 << 20 // the largest article read as a proof, in bytes
	maxProofs  = 4       // articles read as proofs in one survey; the rest waits for the next
)

// prove reads the proofs of a post over a conversation with a server that has it, at most
// budget articles, and returns how many it read. A proof that could not be read for a
// passing reason leaves the post unproved, to be tried again in a later survey.
func (n *network) prove(s *session, p *post, budget int) (read int) {
	if n.recall(p, s.out) {
		return 0
	}
	lines := int64(0)
	bare := p.bare()
	if bare { // a link the user supplied
		var err error
		if lines, err = describe(s, p); err != nil {
			return 0
		}
	}
	// A post is proved in one go or left for the next survey: half a proof would be
	// noted as the whole of it.
	need := 1
	if p.index() != "" {
		need = 2
	}
	if budget < need {
		return 0
	}
	last := p.parts[len(p.parts)-1]
	// A yEnc line holds about 130 bytes, so a header's line count tells when an article
	// of unknown size is too large to be a small proof.
	if last.bytes > proofLimit || lines > proofLimit/130 {
		s.got("(the article is too large to read as a proof)")
	} else {
		y, err := fetchYenc(s, last.id)
		read++
		switch {
		case err == nil:
			if y.size > 0 {
				p.size = y.size
			}
			if y.name != "" {
				p.name = y.name
			}
			p.crc = y.fileCRC()
			if !y.whole() {
				p.partOf(y.part, y.total)
			}
			s.got(fmt.Sprintf("(yEnc: %q, %d bytes%s)", shorten(p.name, 80), p.size, crcNote(p.crc)))
		case errors.Is(err, errNotYenc), errors.Is(err, errYencBroke), errors.Is(err, errTooLarge):
			s.got("(" + err.Error() + ": it asserts nothing strata can compare)")
		default:
			return read
		}
	}
	if index := p.index(); index != "" && !s.lost {
		y, err := fetchYenc(s, index)
		read++
		switch {
		case err == nil:
			p.bind(parsePar2(y.data), s)
		case errors.Is(err, errNotYenc), errors.Is(err, errYencBroke), errors.Is(err, errTooLarge):
			s.got("(" + err.Error() + ": the PAR2 index cannot be read)")
		default:
			return read
		}
	}
	p.proved = true
	n.remember(p, bare, s.out)
	return read
}

func crcNote(crc string) string {
	if crc == "" {
		return ""
	}
	return ", CRC-32 " + crc
}

// partOf notes that the one article a link named turned out to be one part of a larger
// post. The article is still all that is known and asked for, but it is not the whole
// post: no NZB file can be written from it.
func (p *post) partOf(number, total int) {
	if len(p.parts) != 1 || !p.listed {
		return
	}
	p.parts[0].number = max(number, 1)
	p.total, p.listed = max(total, p.parts[0].number, 2), false
}

// index returns the first article of the PAR2 index that may describe the post, if there
// is one small enough to read as a proof.
func (p *post) index() string {
	if p.par2 == nil || p.par2.parts[0].bytes > proofLimit {
		return ""
	}
	return p.par2.id()
}

// fetchYenc reads one article and decodes the yEnc part in it. An article that did not
// arrive intact is treated as damaged: nothing it says is used.
func fetchYenc(s *session, id string) (yencPart, error) {
	body, found, err := s.body(id, proofLimit)
	switch {
	case err != nil:
		return yencPart{}, err
	case !found:
		return yencPart{}, fmt.Errorf("%s no longer has the article", s.srv.host)
	}
	y, err := decodeYenc(body)
	if err == nil && !y.intact() {
		err = errYencBroke
	}
	return y, err
}

// bind takes the MD5 from the PAR2 description of this post's file. The description must
// name the file and, where the yEnc header gave a size, agree with it: a set that
// describes another file of the same name says nothing about this one.
func (p *post) bind(described []par2File, s *session) {
	for _, d := range described {
		name := d.name[strings.LastIndexByte(d.name, '/')+1:] // a set may keep files in folders
		if !strings.EqualFold(name, p.name) {
			continue
		}
		if p.size > 0 && d.size != p.size {
			s.got(fmt.Sprintf("(the PAR2 set describes a %q of %d bytes, not of %d: another file)", shorten(name, 80), d.size, p.size))
			continue
		}
		p.size, p.md5 = d.size, d.md5
		s.got(fmt.Sprintf("(PAR2: %q, %d bytes, MD5 %s)", shorten(name, 80), d.size, d.md5))
		return
	}
	s.got("(the PAR2 index does not describe this file)")
}

// describe reads the header of an article that is known by its Message-ID alone and fills
// in what the post is called, who posted it, when and where. It returns the number of
// lines the header gives for the body, 0 when it gives none.
func describe(s *session, p *post) (lines int64, err error) {
	fields, found, err := s.head(p.id())
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, fmt.Errorf("%s no longer has the article", s.srv.host)
	}
	p.subject, p.poster = headerText(fields["subject"]), headerText(fields["from"])
	if p.subject == "" && p.poster == "" {
		p.subject = "<" + p.id() + ">" // so that it counts as described
	}
	sub := parseSubject(p.subject)
	if p.name = sub.name; sub.total > 1 {
		p.partOf(sub.part, sub.total)
	}
	if posted, dated := parseDate(string(fields["date"])); dated {
		p.date = posted
	}
	for _, group := range strings.Split(string(fields["newsgroups"]), ",") {
		if group = strings.TrimSpace(group); validGroup(group) && len(p.groups) < 4 {
			p.groups = append(p.groups, group)
		}
	}
	// Some servers add the article's size as a field of its own.
	if size, err := strconv.ParseInt(strings.TrimSpace(string(fields["bytes"])), 10, 64); err == nil && size > 0 {
		p.parts[0].bytes = size
	}
	lines, _ = strconv.ParseInt(strings.TrimSpace(string(fields["lines"])), 10, 64)
	return max(lines, 0), nil
}
