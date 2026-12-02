package directconnect

// One conversation with one hub: connect, hold the hub's certificate against what is known
// of it, log in, ask once, gather, hang up. What both protocols share is here; adc.go and
// nmdc.go speak them.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// loginPatience bounds everything from the first byte to the moment the hub has let
	// strata in: its greeting, the login, and the list of its users, which a hub sends
	// every newcomer and which is most of what a large hub says.
	loginPatience = 12 * time.Second
	// gatherTime is how long answers to the one search are gathered. Neither protocol
	// marks the end of a search: a hub passes the question to its users, each answers when
	// its program has looked through its files, and nobody says "that was all". So the
	// answers of one question are those that came within this time: a generous bound for
	// the users of a hub to look through their files.
	gatherTime = 10 * time.Second
	// settleTime is how long an NMDC hub has, once it said "$Hello", to show strata on its
	// list of users. Only from then on does it pass a search on: PtokaX drops a search
	// that comes earlier without a word, and Verlihub answers it with "Invalid login
	// sequence". A hub that shows no list is
	// asked once this time is over. greetTime is how long "Test it" then waits for the
	// list of nicks, to count it; silence is no failure.
	settleTime = 3 * time.Second
	greetTime  = 2 * time.Second
	// lastWords is how long an NMDC hub that said "no" has to say why and hang up.
	lastWords = 2 * time.Second

	// maxMessage bounds one message of a hub. The longest a hub sends by right is NMDC's
	// list of nicks, one command for all users.
	maxMessage = 1 << 20
	// maxSession bounds everything read in one conversation. A hub sends a newcomer a
	// description of every user, some hundred bytes each.
	maxSession = 24 << 20
	// maxSaid is how many of a hub's own messages are kept to quote from, and maxTold how
	// many of them the conversation shows after the search.
	maxSaid = 8
	maxTold = 3
	// maxHits bounds the answers kept of one hub, and perUser those of one user: a client
	// answers a passive searcher with five results at most ("Passive results should be
	// limited to 5", ADC specification, 5.3.7; NMDC specification, 4.4.24). What comes
	// beyond is not counted.
	maxHits = 2000
	perUser = 5
)

var (
	errTooMuch = errors.New("more than strata reads from one hub in one conversation")
	errTooLong = errors.New("a message longer than any a hub has reason to send")
)

// question is what a hub is asked: for a file by its Tiger tree hash, or by words. A
// question without either is none: "Test it" logs in and leaves.
type question struct {
	tth   string // base32, as the network writes it
	words []string
}

func (q question) asked() bool { return q.tth != "" || len(q.words) > 0 }

// hit is one answer of one user. user tells the users of one hub apart for the length of
// one conversation, so that they can be counted; it is never shown, kept or reported.
type hit struct {
	user string
	tth  string // base32
	size int64
	name string // the file's name alone, without the user's folders
}

// about is what a hub told of itself.
type about struct {
	name, topic, software string
	users                 int
	counted               bool
}

// session is one conversation with one hub. Nothing of it outlives the call.
type session struct {
	net  *network
	out  sdk.Sink
	hub  hub
	conn sdk.Conn
	in   *reader
	// beside is how many hubs this call asks at once: what strata says when a hub asks in
	// how many hubs the client is.
	beside int
	// said holds the hub's own words since strata last sent something, the last ones: what
	// a refusal is quoted from. told counts what was shown of them after the search.
	said  []string
	told  int
	about about
	// in tells whether the hub has let strata in.
	entered bool
	// shown is the certificate the hub showed, where the connection is encrypted: what a
	// password that travels as it is typed is held back for (nmdcPassword).
	shown sdk.Certificate

	// ADC: the id the hub gave this session, the ids of the hub's bots, and a fatal status
	// that is waiting for the hub's last word.
	sid   string
	bots  map[string]bool
	fatal *adcMsg
	// NMDC: the nick in the hub's character set, and the names the hub itself spoke under
	// before it let strata in. Users speak in the same form; only the hub's own lines are
	// ever shown. rule is what the hub's software wants between two logins, and loggedAt
	// when it let strata in (pace.go).
	nick     []byte
	voices   map[string]bool
	rule     rule
	loggedAt time.Time
	// verdict is the command an NMDC hub said "no" with, and where the address it sends
	// strata to; both wait for the hub's last word.
	verdict, where string
	// asked is when the search was sent, and first and last how long after it the first
	// and the last answer came that counted: what the time for answers is measured by.
	asked       time.Time
	first, last time.Duration
	// listed says the hub sent its list of nicks: its users are then counted by that.
	// Otherwise they are counted as the hub describes them one by one: seen holds whom it
	// described, to count each once, until the login is over.
	listed bool
	seen   map[string]bool
}

// open begins a conversation and logs in. Every conversation begins here, so here a hub
// that asked to be left alone is left alone: it is not connected to before its time.
func (n *network) open(ctx context.Context, out sdk.Sink, h hub, me identity, beside int) (*session, error) {
	if wait := n.resting(out, h); wait > 0 {
		sdk.Tracef(out, "%s is not asked: it wanted to be left alone, for another %s.", h.addr, wait)
		return nil, sdk.Busy(wait, "%s asked to be left alone for another %s", h.addr, wait)
	}
	if h.proto == nmdc {
		if err := n.await(ctx, out, h); err != nil {
			return nil, err
		}
	}
	sdk.Tracef(out, "> %s: connect, %s", h.addr, h.protection())
	conn, err := n.host.Dial(ctx, h.addr, h.security())
	if err != nil {
		sdk.Tracef(out, "< %s: no connection (%v)", h.addr, err)
		return nil, err // the host says whom it could not reach and why, in its own words
	}
	s := &session{net: n, out: out, hub: h, conn: conn, beside: beside, voices: map[string]bool{}, bots: map[string]bool{}, seen: map[string]bool{}}
	if err := s.certify(); err != nil {
		conn.Close()
		return nil, err
	}
	if h.proto == adc {
		s.in = &reader{r: bufio.NewReaderSize(conn, 16<<10), end: '\n', left: maxSession}
		err = s.adcLogin(me)
	} else {
		s.in = &reader{r: bufio.NewReaderSize(conn, 16<<10), end: '|', left: maxSession}
		err = s.nmdcLogin()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	s.entered = true
	return s, nil
}

// protection says for the trace how the connection is protected.
func (h hub) protection() string {
	switch {
	case !h.secure:
		return "without encryption"
	case h.pin != "":
		return "encrypted, to the one certificate the address states"
	}
	return "encrypted, to the certificate this hub showed before, or its first"
}

// certify says which certificate the hub showed, and for a hub whose address states none
// decides whether it is the hub that was there before (sdk.FirstUse): before anything is
// sent. A hub that shows another certificate than the one strata knows is not spoken to.
func (s *session) certify() error {
	shown, encrypted := s.conn.Certificate()
	if !encrypted {
		return nil
	}
	s.shown = shown
	ends := shown.NotAfter.UTC().Format(time.DateOnly)
	if s.hub.pin != "" {
		sdk.Tracef(s.out, "< %s: its certificate (SHA-256 %s, ends %s) is the one the address states.", s.hub.addr, shown.Fingerprint, ends)
		return nil
	}
	since, err := sdk.FirstUse(s.net.host, s.hub.addr, s.conn)
	if err != nil {
		sdk.Tracef(s.out, "< %s: its certificate (SHA-256 %s, ends %s) is not taken: nothing is sent.", s.hub.addr, shown.Fingerprint, ends)
		return fmt.Errorf("%s: %w", s.hub.addr, err)
	}
	now := s.net.host.Now()
	how := "known since " + since.UTC().Format(time.DateOnly)
	if !since.Before(now.Truncate(time.Second)) {
		how = "taken now, at its first use"
	}
	if shown.Vouched {
		how += ", and the public authorities vouch for it"
	}
	if !shown.NotAfter.After(now) {
		// By its own word it holds no longer: it is taken, and nothing is kept of it, so
		// that whatever this hub shows next is taken too.
		sdk.Tracef(s.out, "< %s: its certificate (SHA-256 %s) ended %s: it is taken and not kept, so the hub is not known by it the next time.",
			s.hub.addr, shown.Fingerprint, ends)
		return nil
	}
	sdk.Tracef(s.out, "< %s: its certificate (SHA-256 %s) is %s, and ends %s.", s.hub.addr, shown.Fingerprint, how, ends)
	return nil
}

// close hangs up. Neither protocol has a word for leaving: a client that goes closes its
// connection ("the client should simply terminate the connection", NMDC specification, 4.4.37).
func (s *session) close() {
	s.conn.Close()
	if s.hub.proto == nmdc && s.entered {
		s.left()
	}
}

// ask sends the one search and gathers the answers until gatherTime is over.
func (s *session) ask(q question) ([]hit, error) {
	s.seen = nil // nobody is counted any more
	if s.hub.proto == adc {
		return s.adcSearch(q)
	}
	return s.nmdcSearch(q)
}

// bound sets how long the hub has for what comes next.
func (s *session) bound(d time.Duration) error {
	return s.conn.SetDeadline(s.net.host.Now().Add(d))
}

// send writes what strata says. What the hub said before then belongs to an earlier step.
//
// A write that fails is no silence of the hub's. A hub that turns a client away says why
// and hangs up, and whatever the client sends after that meets a closed connection, while
// the hub's words still wait to be read. So the hub is heard out before the failure is
// made (heardOut).
func (s *session) send(b []byte) error {
	if _, err := s.conn.Write(b); err != nil {
		return s.heardOut(err)
	}
	s.said = nil
	return nil
}

// heardOut reads what a hub said before it hung up, once something could not be sent to
// it. It returns the hub's refusal where it said one, the end of the stream where it hung
// up, so that its words become the failure (lost), and otherwise the failure of the write.
func (s *session) heardOut(sendErr error) error {
	if sdk.ReasonOf(sendErr) == sdk.ReasonTimeout || s.bound(lastWords) != nil {
		return sendErr // it did not hang up: it stopped reading, or strata closed
	}
	for {
		var err error
		if s.hub.proto == adc {
			var m adcMsg
			if m, err = s.adcNext(); err == nil {
				err = s.adcHears(m)
			}
		} else {
			var cmd []byte
			if cmd, err = s.in.next(); err == nil {
				_, err = s.nmdcHears(cmd)
			}
		}
		var no *refusal
		switch {
		case err == nil:
		case errors.As(err, &no), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return err
		default:
			return sendErr
		}
	}
}

// hears notes what the hub itself said in one message, as one line.
//
// Before strata is let in, a hub speaks to say why not: those words are kept, to be quoted
// in the failure. Once it is in, a hub says much that is nobody's business here: a
// greeting, the last lines of its users' chat, and often what it knows of the client
// itself, its address and where that lies. So of what comes then only two things are
// taken: the last message, which is the reason when the hub hangs up after it; and, shown
// in the conversation, a message about the search, which is what a hub says to a question
// it does not pass on ("Don't search too often", "Minimum search length is 4
// characters").
func (s *session) hears(line string) {
	line = s.hub.words(line)
	if line == "" {
		return
	}
	if !s.entered {
		if s.said = append(s.said, line); len(s.said) > maxSaid {
			s.said = s.said[1:]
		}
		return
	}
	s.said = []string{line}
	if s.asked.IsZero() || s.told == maxTold || !strings.Contains(strings.ToLower(line), "search") {
		return
	}
	s.told++
	sdk.Tracef(s.out, "< %s: it says %s", s.hub.addr, strconv.Quote(line))
}

// words makes what a hub said in its own words fit to show: without the addresses in it,
// masked, cleaned and cut.
func (h hub) words(text string) string {
	return h.fit(addresses.ReplaceAllString(text, "(an address)"), 300)
}

// addresses finds what is written as an internet address: four numbers with dots, or
// groups of hexadecimal digits with at least three colons. A hub tells a client its own
// address, in its greeting and in a ban; a conversation gets passed on, and whose address
// it was asked from is not part of it.
var addresses = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b|(?:[0-9A-Fa-f]{0,4}:){3,7}[0-9A-Fa-f]{0,4}`)

// quote returns the hub's own words since strata last spoke, to end a failure with.
func (s *session) quote() string {
	if len(s.said) == 0 {
		return ""
	}
	lines := s.said[max(0, len(s.said)-3):] // the last ones: a hub says why at the end
	quoted := make([]string, len(lines))
	for i, line := range lines {
		quoted[i] = strconv.Quote(line)
	}
	return "; it says " + strings.Join(quoted, " and ")
}

// asking notes that the one search was sent, and when, and shows it: a line is shown as
// sent once it was sent.
func (s *session) asking(q question) {
	s.asked = s.net.host.Now()
	if q.tth != "" {
		sdk.Tracef(s.out, "> %s: who has the file with the Tiger tree hash %s?", s.hub.addr, q.tth)
		return
	}
	sdk.Tracef(s.out, "> %s: who has a file named with %s?", s.hub.addr, strconv.Quote(strings.Join(q.words, " ")))
}

// answered notes when an answer came.
func (s *session) answered() {
	since := s.net.host.Now().Sub(s.asked)
	if s.first == 0 {
		s.first = max(since, time.Millisecond)
	}
	s.last = since
}

// gathered ends the gathering of answers. The time being over is its ordinary end. A hub
// that hangs up before that has not been asked to the end: what came stands, and without
// an answer the hub failed.
func (s *session) gathered(hits []hit, dropped int, err error) ([]hit, error) {
	if dropped > 0 {
		sdk.Tracef(s.out, "< %s: %d answers beyond the %d a user sends a searcher like strata, or beyond %d in all, are not counted",
			s.hub.addr, dropped, perUser, maxHits)
	}
	switch {
	case errors.Is(err, errTooMuch), errors.Is(err, errTooLong):
		sdk.Tracef(s.out, "< %s: %v", s.hub.addr, err)
		if len(hits) == 0 {
			return nil, fmt.Errorf("%s sent %w", s.hub.addr, err)
		}
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		sdk.Tracef(s.out, "< %s: it hangs up before the time for answers is over", s.hub.addr)
		if len(hits) == 0 {
			return nil, fmt.Errorf("%w: %s hung up after the question%s", sdk.ErrUnreachable, s.hub.addr, s.quote())
		}
	}
	return hits, nil
}

// lost turns a read or write that failed into the failure of the hub. when says at which
// point of the conversation, for people.
func (s *session) lost(err error, when string) error {
	var no *refusal
	switch {
	case errors.As(err, &no):
		return err
	case s.fatal != nil:
		return s.adcRefused(nil) // the hub said why, and then hung up or fell silent
	case s.verdict != "":
		return s.nmdcRefused()
	case errors.Is(err, errTooMuch), errors.Is(err, errTooLong):
		sdk.Tracef(s.out, "< %s: %v", s.hub.addr, err)
		return fmt.Errorf("%s sent %w", s.hub.addr, err)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		if len(s.said) > 0 {
			// A hub that turns a client away says why and hangs up: its words are the answer.
			sdk.Tracef(s.out, "< %s: it turns strata away, and hangs up", s.hub.addr)
			return fmt.Errorf("%s turned strata away %s%s", s.hub.addr, when, s.quote())
		}
		sdk.Tracef(s.out, "< %s: it hangs up %s, without a word", s.hub.addr, when)
		return fmt.Errorf("%w: %s hung up %s without saying why%s", sdk.ErrUnreachable, s.hub.addr, when, s.hint())
	}
	// The deadline passed or the connection broke: either way the hub stopped answering.
	// The cause goes to the trace: its wording is the host's.
	sdk.Tracef(s.out, "< %s: no answer (%v)", s.hub.addr, err)
	if len(s.said) > 0 {
		// It said something and then no more: its words say more than a guess would.
		return fmt.Errorf("%w: %s stopped answering %s%s", sdk.ErrUnreachable, s.hub.addr, when, s.quote())
	}
	return fmt.Errorf("%w: %s stopped answering %s%s", sdk.ErrUnreachable, s.hub.addr, when, s.hint())
}

// hint says what a hub that falls silent or hangs up during the login often is: one of
// the other protocol, or one that encrypts where the address says it does not.
func (s *session) hint() string {
	if s.entered {
		return ""
	}
	if s.hub.proto == adc {
		return "; if it is an NMDC hub, its address begins with dchub:// or nmdcs://"
	}
	return "; an ADC hub waits for the client to speak first: if it is one, its address begins with adc:// or adcs://"
}

// refusal is a hub's "no" to the login, or its sending strata away: an answer, with the
// class it is reported under.
type refusal struct{ err error }

func (r *refusal) Error() string { return r.err.Error() }
func (r *refusal) Unwrap() error { return r.err }

// refuse makes a refusal and traces it.
func (s *session) refuse(what string, err error) error {
	sdk.Tracef(s.out, "< %s: %s", s.hub.addr, what)
	return &refusal{err}
}

// reader reads the messages of a hub, each up to its ending, within the bounds of one
// message and of one conversation.
type reader struct {
	r    *bufio.Reader
	end  byte
	left int
}

// next returns the next message without its ending. The bytes are the reader's: they hold
// until the next call.
func (r *reader) next() ([]byte, error) {
	var long []byte
	for {
		part, err := r.r.ReadSlice(r.end)
		if r.left -= len(part); r.left < 0 {
			return nil, errTooMuch
		}
		switch {
		case err == nil && long == nil:
			return part[:len(part)-1], nil
		case err == nil:
			long = append(long, part...)
			return long[:len(long)-1], nil
		case !errors.Is(err, bufio.ErrBufferFull):
			return nil, err
		}
		if len(long)+len(part) > maxMessage {
			return nil, errTooLong
		}
		long = append(long, part...)
	}
}
