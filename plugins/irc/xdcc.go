package irc

// What a bot is asked, and what it answers.
//
// XDCC is a custom, not a protocol: a bot takes commands in private messages and
// answers by NOTICE. The bot that matters is iroffer-dinoex; its lines are those iroffer-dinoex 3.35
// writes, and strata sends it two commands and no other:
//
//	XDCC SEARCH <words>     Searching for "<words>"...
//	                         - Pack #<n> matches, "<description>"     one for each pack
//	                        Sorry, nothing was found, try a XDCC LIST   or this
//	                        Search limit exceeded, ...                  or this at the end
//	XDCC INFO <n>           Pack Info for Pack #<n>:
//	                         Filename       <name>
//	                         Filesize       <bytes> [<rounded>]
//	                         md5sum         <hex>          where the bot computed it
//	                         crc32          <HEX>          the same
//	                        ** Invalid Pack Number, Try Again           or this
//	                        ** XDCC INFO denied, ...                    or this
//
// Never XDCC LIST, SEND or GET, never DCC, never CTCP: a list is a file the bot sends,
// and the others ask for one. The only place a line to a bot is written is request.line.
//
// How the end of an answer is known. iroffer marks none: the packs that match a search
// just stop, and so do the facts of a pack. It sends its lines to every user through one
// queue, in order, two seconds a line. So an answer has ended when
//
//   - the line came that iroffer writes last: "Sorry, nothing was found", "Search limit
//     exceeded", and for the facts of a pack the crc32, after which only what strata
//     does not need can follow;
//   - or the answer to the next request began: strata sends that request as soon as the
//     answer before it has begun, and the bot answers in the order it was asked;
//   - or nothing came for five seconds (lull).
//
// A refusal ("** ...") takes another way through the bot and can overtake the lines of
// an answer. So at most one request is on its way unanswered: a refusal is that one's.

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// packsMost is how many packs of one bot strata keeps in mind in one question. A bot's
// lines come two seconds apart, so a session hears some twenty; the bound is for a bot
// that is none.
const packsMost = 100

// request is one command sent to a bot.
type request struct {
	search string // the words of an XDCC SEARCH; "" for an XDCC INFO
	number int    // the pack of an XDCC INFO
	exact  bool   // a search by a file's name: packs of that name are asked the facts of
}

// line is the request as it is sent: the one place a message to a bot is written.
func (r request) line(bot string) string {
	if r.search != "" {
		return "PRIVMSG " + bot + " :XDCC SEARCH " + r.search
	}
	return "PRIVMSG " + bot + " :XDCC INFO " + strconv.Itoa(r.number)
}

// pack is what a bot said of one pack in this session.
type pack struct {
	number int
	shown  string // what a search called it: the pack's description, most often its file name
	found  string // the name it was searched by
	asked  bool   // XDCC INFO was sent for it
	facts  bool   // XDCC INFO was answered
	name   string // Filename
	size   int64  // Filesize, in bytes
	md5    string // md5sum, lower-case hex; "" where the bot states none
	crc32  string // crc32, lower-case hex
}

// title is what the pack is called: its file name where the bot stated it, else what the
// search showed.
func (p *pack) title() string {
	if p.name != "" {
		return p.name
	}
	return p.shown
}

// knownCopy is a copy this row reported before.
type knownCopy struct {
	locator string
	name    string
	size    int64 // 0: the locator names none
	number  int   // the number the pack had; 0: unknown
	pack    *pack // the pack that is this copy, once the bot showed it again
	denied  bool  // the bot answered a search for exactly this name with "nothing was found"
}

// ask is the conversation with one bot inside a session.
type ask struct {
	b     bot
	s     *session
	words string // a question by words; "" for a question about a file

	label string       // the file's name; "" where it may not be told
	known []*knownCopy // the copies of this row to look for again
	most  int          // how many copies this bot may report; 0 for any number

	todo     []request
	waiting  *request // sent, and its answer has not begun
	open     *request // its answer is being read
	due      time.Time
	heard    bool // the bot said something
	sent     int  // requests sent
	infos    int
	searches map[string]bool // names searched for, folded
	planned  bool            // the INFO of the known copies were queued

	packs   map[int]*pack
	order   []int  // the numbers, in the order the bot named them
	current *pack  // the pack whose facts are being read
	more    bool   // a search said that it shows only part of what matches
	noInfo  string // why the bot states no pack's facts: its words
	done    bool
	cut     bool  // the session ended before the bot's answers did
	err     error // why the bot could not be asked to the end
}

// start sends the first request of an ask.
func (a *ask) start() {
	a.packs, a.searches = map[int]*pack{}, map[string]bool{}
	if a.words != "" {
		a.todo = append(a.todo, request{search: a.words})
	}
	a.advance()
}

// advance sends the next request if one may be sent: none is on its way unanswered.
// Where nothing is left to send or to read, the ask is done.
func (a *ask) advance() {
	if a.done || a.waiting != nil {
		return
	}
	if len(a.todo) == 0 {
		a.plan()
	}
	if len(a.todo) == 0 {
		a.done = a.open == nil
		return
	}
	next := a.todo[0]
	a.todo = a.todo[1:]
	line := next.line(a.b.nick)
	if len(line) > sendLimit {
		a.s.note("the name is too long for one line to " + a.b.nick + ": it is not searched for")
		a.advance()
		return
	}
	if err := a.s.send(line); err != nil {
		a.fail(err)
		return
	}
	a.sent++
	a.waiting = &next
	a.due = a.s.now().Add(answerPatience)
}

// plan decides what a question about a file asks next, from what the bot said so far.
//
// First the facts of each known copy, by the number it had. Then a search for every name
// that is still looked for: the file's name, unless a known copy of that name was just
// seen, and the name of each known copy that was not at its number. Then the facts of
// the packs a search showed under such a name. It waits while the facts of a pack are
// still coming: what they say decides what is asked next.
func (a *ask) plan() {
	if a.words != "" {
		return
	}
	if !a.planned {
		a.planned = true
		for _, k := range a.known {
			if k.number > 0 && a.mayInfo(k.number) {
				a.todo = append(a.todo, a.info(k.number))
			}
		}
		if len(a.todo) > 0 {
			return
		}
	}
	if a.open != nil && a.open.search == "" && a.current != nil && a.current.size == 0 {
		return // the facts of a pack have begun: its name and size come next
	}
	a.match()
	for _, name := range a.wanted() {
		if !a.searches[strings.ToLower(name)] && len(a.searches) < searchMost {
			a.searches[strings.ToLower(name)] = true
			a.todo = append(a.todo, request{search: name, exact: true})
			return
		}
	}
	// The packs a search showed: those it showed under the name itself first, and the
	// others, which the bot found by a file name it does not show, once the search ended.
	for _, exact := range []bool{true, false} {
		for _, n := range a.order {
			p := a.packs[n]
			if p.asked || p.found == "" || strings.EqualFold(p.shown, p.found) != exact {
				continue
			}
			if !exact && a.open != nil && a.open.search != "" {
				return // more packs may come that carry the name itself
			}
			if a.mayInfo(n) {
				a.todo = append(a.todo, a.info(n))
				return
			}
		}
	}
}

// mayInfo says whether the facts of one more pack can be asked for: the bot states
// them, the question has not asked for too many, the pack was not asked about yet, and
// there is time left for the answer.
func (a *ask) mayInfo(number int) bool {
	if p := a.packs[number]; p != nil && p.asked {
		return false
	}
	need := infoTime
	if a.open != nil {
		need += infoBehind // the bot first sends what is left of the answer it is at
	}
	return a.noInfo == "" && a.infos < infoMost && a.s.until.Sub(a.s.now()) >= need
}

// info is the request for the facts of a pack, counted.
func (a *ask) info(number int) request {
	a.infos++
	a.pack(number).asked = true
	return request{number: number}
}

// pack returns what is known of the pack of a number.
func (a *ask) pack(number int) *pack {
	p := a.packs[number]
	if p == nil {
		p = &pack{number: number}
		a.packs[number] = p
		a.order = append(a.order, number)
	}
	return p
}

// wanted lists the names still looked for: the file's, and those of the known copies no
// pack was matched to.
func (a *ask) wanted() []string {
	var names []string
	add := func(name string) {
		for _, have := range names {
			if strings.EqualFold(have, name) {
				return
			}
		}
		names = append(names, name)
	}
	labelSeen := false
	for _, k := range a.known {
		if k.pack == nil {
			add(k.name)
		} else if strings.EqualFold(k.name, a.label) {
			labelSeen = true
		}
	}
	if a.label != "" && !labelSeen {
		add(a.label)
	}
	return names
}

// match ties each known copy to the pack that is it: one of its name, and of its size
// where the copy's locator names one. A pack is one copy's.
func (a *ask) match() {
	taken := map[*pack]bool{}
	for _, k := range a.known {
		if k.pack != nil {
			taken[k.pack] = true
		}
	}
	for _, k := range a.known {
		for _, n := range a.order {
			p := a.packs[n]
			if k.pack != nil || taken[p] || !p.facts || !strings.EqualFold(p.name, k.name) || (k.size > 0 && p.size != k.size) {
				continue
			}
			k.pack, taken[p] = p, true
		}
	}
}

// hear takes one line the bot sent strata, as it came: its spaces are the bot's.
func (a *ask) hear(text string) {
	a.heard = true
	a.s.got(clean(a.b.nick, nickLimit) + ": " + clean(text, 300))
	if a.done {
		return
	}
	line := strings.TrimLeft(text, " ")
	if wait, is := ignoring(line); is {
		rest(a.s.host, a.s.out, a.b.who(), a.b.nick, wait)
		a.fail(sdk.Busy(wait, "%s ignores strata for %s, because it was asked too often (%s)", clean(a.b.nick, nickLimit), wait, clean(line, 160)))
		return
	}
	switch {
	case strings.HasPrefix(line, "Searching for "):
		a.begin(true)
	case strings.HasPrefix(line, "- Pack #"):
		a.begin(true)
		if n, shown, ok := matchLine(line); ok && a.open != nil && a.open.search != "" {
			if a.packs[n] == nil && len(a.packs) >= packsMost {
				a.more = true
				break
			}
			p := a.pack(n)
			p.shown = shown
			if a.open.exact {
				p.found = a.open.search
			}
		}
	case strings.HasPrefix(line, "Sorry, nothing was found"):
		a.begin(true)
		if a.open != nil && a.open.search != "" {
			for _, k := range a.known {
				k.denied = k.denied || strings.EqualFold(k.name, a.open.search)
			}
			a.open = nil
		}
	case strings.HasPrefix(line, "Search limit exceeded"):
		a.begin(true)
		a.more = true
		if a.open != nil && a.open.search != "" {
			a.open = nil
		}
	case strings.HasPrefix(line, "Pack Info for Pack #"):
		a.begin(false)
		digits := strings.TrimRight(strings.TrimPrefix(line, "Pack Info for Pack #"), ": ")
		if n, ok := number(digits); ok && n > 0 && n < 1<<20 && a.open != nil && a.open.search == "" {
			a.current = a.pack(int(n))
			a.current.facts = true
		}
	case strings.HasPrefix(line, "**"):
		a.refuse(line)
	case strings.HasPrefix(line, "Sorry, this command is unsupported") && a.waiting != nil:
		a.fail(fmt.Errorf("%w: %s does not know the request strata sent (%s): it is no bot strata can ask", sdk.ErrUnsupported, clean(a.b.nick, nickLimit), clean(line, 160)))
		return
	case a.open != nil && a.open.search == "" && a.current != nil:
		field, value, _ := strings.Cut(line, " ")
		a.fact(field, strings.TrimLeft(value, " "))
	}
	a.due = a.s.now().Add(lull)
	if a.waiting != nil {
		a.due = a.s.now().Add(answerPatience)
	}
	a.advance()
}

// begin notes that the answer to a request has begun: to the one on its way, if it is of
// that kind. The answer before it has ended with that.
func (a *ask) begin(search bool) {
	if a.waiting == nil || (a.waiting.search != "") != search {
		return
	}
	a.open, a.waiting, a.current = a.waiting, nil, nil
}

// fact takes one line of the facts of a pack. The lines strata needs are four; the
// crc32 is the last of them, and what follows it (the crc32 of what an archive holds,
// "is protected by password") changes nothing.
func (a *ask) fact(field, value string) {
	p := a.current
	switch field {
	case "Filename":
		p.name = value
	case "Filesize":
		digits, _, _ := strings.Cut(value, " ")
		if n, ok := number(digits); ok {
			p.size = n
		}
	case "md5sum":
		if isHexName(value, 32) {
			p.md5 = strings.ToLower(value)
		}
	case "crc32":
		if isHexName(value, 8) {
			p.crc32 = strings.ToLower(value)
		}
		a.open, a.current = nil, nil
	}
}

// refuse takes a line that begins with "**": the bot's "no" to the request that is on its
// way. Only XDCC INFO is refused so.
func (a *ask) refuse(text string) {
	if a.waiting == nil || a.waiting.search != "" {
		return
	}
	number := a.waiting.number
	a.waiting = nil
	if strings.Contains(text, "Invalid Pack Number") {
		// No pack has that number now: the list is shorter, or the pack is hidden from
		// this user. The bot says the same for both.
		delete(a.packs, number)
		for i, n := range a.order {
			if n == number {
				a.order = append(a.order[:i], a.order[i+1:]...)
				break
			}
		}
		return
	}
	a.noInfo = clean(text, 200)
}

// lapse is called when nothing came from the bot until its due time.
func (a *ask) lapse() {
	if a.done {
		return
	}
	if a.waiting != nil {
		what := "did not answer"
		if a.heard {
			what = "stopped answering"
		}
		hint := ""
		if !a.heard && a.b.channel == "" {
			hint = "; a bot may answer only whom it shares a channel with: the row can name the channel"
		}
		a.waiting = nil
		a.fail(fmt.Errorf("%s %s within %s%s: %w", clean(a.b.nick, nickLimit), what, answerPatience, hint, context.DeadlineExceeded))
		return
	}
	// Silence ends the answer that was being read.
	a.open, a.current = nil, nil
	a.advance()
}

// cutShort ends the ask because the session's time is over. What the bot said until then
// stands. Where it had shown a pack and was in the middle of an answer, that is all: the
// packs are reported, and nothing is said of what was not heard. Otherwise the bot was
// not asked to the end, and its row fails.
func (a *ask) cutShort() {
	if a.done {
		return
	}
	a.cut = true
	if a.waiting == nil && a.open != nil && len(a.order) > 0 {
		a.open, a.current, a.done = nil, nil, true
		return
	}
	a.fail(fmt.Errorf("there was no time left to hear %s to the end: %w", clean(a.b.nick, nickLimit), context.DeadlineExceeded))
}

// fail ends the ask: the bot could not be asked to the end.
func (a *ask) fail(err error) {
	if !a.done {
		a.done, a.err = true, err
	}
}

// matchLine reads ` - Pack #<n> matches, "<description>"`.
func matchLine(text string) (n int, shown string, ok bool) {
	_, rest, found := strings.Cut(text, "Pack #")
	if !found {
		return 0, "", false
	}
	digits, rest, found := strings.Cut(rest, " matches, \"")
	value, isNumber := number(digits)
	if !found || !isNumber || value < 1 || value >= 1<<20 {
		return 0, "", false
	}
	shown = strings.TrimSuffix(strings.TrimRight(rest, " "), "\"")
	return int(value), shown, shown != ""
}

// isHexName reports whether text is a name of a length in hex.
func isHexName(text string, length int) bool {
	if len(text) != length {
		return false
	}
	for i := 0; i < len(text); i++ {
		if !isHex(text[i]) {
			return false
		}
	}
	return true
}

// converse runs the asks of one session to their end: it reads what the server passes
// on, hands each bot's lines to its ask, and lets the silence of a bot end that bot's
// answer and nobody else's.
func (s *session) converse(asks []*ask) {
	for _, a := range asks {
		a.start()
	}
	for {
		var deadline time.Time
		for _, a := range asks {
			if !a.done && (deadline.IsZero() || a.due.Before(deadline)) {
				deadline = a.due
			}
		}
		if deadline.IsZero() {
			return // every ask is done
		}
		m, err := s.next(deadline)
		now := s.now()
		switch {
		case err == nil:
			s.pass(asks, m)
		case err != errSilent:
			err = s.refused(err, "stopped answering")
			for _, a := range asks {
				a.fail(err)
			}
			return
		}
		if !now.Before(s.until) {
			// The session's time is over, whatever was read last: no bot's silence is
			// taken for the end of its answer from here on.
			for _, a := range asks {
				a.cutShort()
			}
			return
		}
		for _, a := range asks {
			if !a.done && !a.due.After(now) {
				a.lapse()
			}
		}
	}
}

// pass hands a message to the ask it belongs to: a bot's line to strata, or the server's
// word about a message to a bot.
func (s *session) pass(asks []*ask, m message) {
	switch n := m.numeric(); {
	case (m.command == "NOTICE" || m.command == "PRIVMSG") && s.same(m.param(0), s.nick):
		for _, a := range asks {
			if s.same(m.nick(), a.b.nick) {
				a.hear(m.last())
				return
			}
		}
	case n == 401 || n == 406:
		for _, a := range asks {
			if s.same(m.param(1), a.b.nick) {
				s.got(m.shown(s.l))
				a.fail(fmt.Errorf("%w: %s is not on %s right now (%s)", sdk.ErrUnreachable, clean(a.b.nick, nickLimit), s.l.name(), m.shown(s.l)))
			}
		}
	case n >= 400 && n < 600:
		for _, a := range asks {
			if a.waiting != nil && s.same(m.param(1), a.b.nick) {
				s.got(m.shown(s.l))
				a.fail(fmt.Errorf("%s does not pass strata's message on to %s (%s)", s.l.name(), clean(a.b.nick, nickLimit), m.shown(s.l)))
			}
		}
	}
}
