package irc

// One session at an IRC server: connect, come in (capabilities, a login, NICK and USER),
// say what strata is where the server has a word for it, join a channel if a row names
// one, ask, and leave with QUIT. The commands are those of RFC 1459 and 2812; the
// capabilities and the login are IRCv3's (CAP, SASL PLAIN), the mark of a bot its
// "bot-mode" (IRCv3 specifications).
//
// A server is not trusted to keep to any of it. Every line has a length limit and the
// whole session a limit of bytes, every step a deadline, and a session that got out of
// step is given up (lost) and only hung up.
//
// Time. A deadline is a moment on the host's clock: Host.Now plus the patience a step
// gets. This plugin reads under deadlines that are meant to run out (a bot's answer ends
// in silence), and when a read ran out the host's clock stands at its deadline: in
// strata because that time has passed, in a test because the test kit moves it there.

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// lineLimit is the longest line read. A line is 512 bytes in RFC 1459; with IRCv3's
	// message tags, which strata does not ask for, a server may send 8191 more.
	lineLimit = 16 << 10
	// readLimit is the most read in one session: a greeting can be a page of rules, and
	// a bot's answers are some hundred bytes each.
	readLimit = 1 << 20
	// sendLimit is the longest line sent, without its line ending (RFC 1459 section 2.3).
	sendLimit = 510
	// who is what strata calls itself where the protocol asks who is calling: the user
	// name and the real name of USER.
	who = "strata"
)

// errSilent says that a read ran out: nothing came before its deadline. It is no failure
// by itself: an answer without a last line ends so.
var errSilent = errors.New("nothing came in time")

// closed is the error of a link the server closed with a word: "ERROR :Closing Link ...".
type closed struct{ words string }

func (c *closed) Error() string { return c.words }

// session is one conversation with one server. It is used by one goroutine.
type session struct {
	host sdk.Host
	root context.Context // the caller's context: when it ends, the server is not to blame
	out  sdk.Sink
	l    login
	conn sdk.Conn
	r    *bufio.Reader
	// partial holds the start of a line that had not ended when a read ran out.
	partial []byte
	read    int       // bytes read so far
	until   time.Time // when the session must end, on the host's clock
	pace    pace
	lost    bool        // the conversation is over or out of step
	closing bool        // a line could not be sent, and what the server said last is being read
	unhook  func() bool // stops watching for the caller's cancellation

	nick    string // the nick the server knows strata by
	ascii   bool   // the server compares names as ASCII (CASEMAPPING=ascii), not by RFC 1459's rule
	botMode string // the user mode that marks a bot (BOT=), "" where the server has none
	// members holds, for each channel joined, who the server said is in it; both folded.
	members map[string]map[string]bool
}

// now is the host's clock, by which every deadline and the end of the session are told.
func (s *session) now() time.Time { return s.host.Now() }

// same reports whether two nicks or channel names are one to this server.
func (s *session) same(a, b string) bool { return fold(a, s.ascii) == fold(b, s.ascii) }

// connect opens a session: it dials and decides whether the far end is the server that is
// meant. Nothing is sent yet.
//
// A certificate the public authorities vouch for is enough. One nobody vouches for is
// taken only where the row says that the server makes its own, and then by trust on first
// use (sdk.FirstUse). Without that switch nothing is sent under it, neither a nick nor a
// login: the row fails with the certificate and the switch
// named. So every encrypted row is dialled in the mode that tells which certificate was
// shown, and the verdict is the host's (Certificate.Vouched), as the mode TLS has it.
//
// Every session begins here, so here a server that asked to be left alone is left alone:
// it is not connected to before the time it named, by a question or by "Test it".
func (n *network) connect(ctx context.Context, out sdk.Sink, l login, until time.Time) (*session, error) {
	if wait := resting(n.host, out, l.addr(), l.name()); wait > 0 {
		sdk.Tracef(out, "%s is not asked: it wanted to be left alone, for another %s.", l.name(), wait)
		return nil, sdk.Busy(wait, "%s asked to be left alone for another %s", l.name(), wait)
	}
	s := &session{host: n.host, root: ctx, out: out, l: l, until: until, members: map[string]map[string]bool{}}
	mode, how := sdk.Plain, "not encrypted"
	switch {
	case l.secure && l.ownCert:
		mode, how = sdk.Unverified, "encrypted, taking the server's own certificate"
	case l.secure:
		mode, how = sdk.Unverified, "encrypted"
	}
	s.sent("connect to " + l.addr() + " (" + how + ")")
	// Connecting has no connection yet to set a deadline on: the Host bounds the attempt.
	conn, err := n.host.Dial(ctx, l.addr(), sdk.Security{Mode: mode})
	if err != nil {
		s.got(err.Error())
		return nil, err
	}
	s.conn, s.r = conn, bufio.NewReaderSize(conn, lineLimit)
	s.watch()
	if shown, encrypted := conn.Certificate(); encrypted {
		known := "the public authorities vouch for it"
		if !shown.Vouched && !l.ownCert {
			mark := shown.Fingerprint
			if len(mark) > 16 {
				mark = mark[:16] + "…"
			}
			err := fmt.Errorf("%w: %s shows a certificate that no public authority vouches for (SHA-256 %s), so nothing was sent, "+
				"no nick and no password; if this is the server you mean and it makes its own certificate, switch on "+
				"\"Accept the server's own certificate\" in this bot's row", sdk.ErrNotReady, l.name(), mark)
			s.got("certificate SHA-256 " + shown.Fingerprint + ": nobody vouches for it, and this row does not say that the server makes its own; nothing is sent")
			s.close()
			return nil, err
		}
		if l.ownCert {
			// Before the first byte is sent: a server that shows another certificate than
			// the one known is told nothing, not even a nick.
			since, err := sdk.FirstUse(n.host, l.addr(), conn)
			if err != nil {
				s.got(err.Error())
				s.close()
				return nil, err
			}
			known = "nobody vouches for it; strata has known it since " + since.UTC().Format(time.DateOnly)
			if shown.Vouched {
				known = "the public authorities vouch for it; strata has known it since " + since.UTC().Format(time.DateOnly)
			}
		}
		s.got("certificate SHA-256 " + shown.Fingerprint + ": " + known + ", and it ends " + shown.NotAfter.UTC().Format(time.DateOnly))
	}
	return s, nil
}

// watch closes the connection the moment the caller gives up, which ends a read that
// waits for a server. It runs on a goroutine of its own, which the core does not guard.
func (s *session) watch() {
	conn, out, name := s.conn, s.out, s.l.name()
	s.unhook = context.AfterFunc(s.root, func() {
		defer func() {
			if fault := recover(); fault != nil {
				out.Failed("", fmt.Errorf("the irc plugin broke while hanging up on %s (%v): a fault in the plugin", name, fault))
			}
		}()
		conn.Close()
	})
}

// register brings the session in: capabilities, the login where the row has one, NICK and
// USER, up to the server's welcome (001), where a session begins.
//
// A server that knows capabilities holds the welcome back until CAP END; one that does
// not (an older server) says nothing to CAP LS and welcomes at once. So strata sends all three
// lines and reads what comes.
func (s *session) register() error {
	for _, line := range []string{"CAP LS 302", "NICK " + s.l.nick, "USER " + who + " 0 * :" + who} {
		if err := s.send(line); err != nil {
			return err
		}
	}
	var offered []string
	asked, loggedIn := false, false // AUTHENTICATE PLAIN is on its way; the login was taken
	for {
		m, err := s.next(s.now().Add(stepPatience))
		if err != nil {
			return s.refused(err, "did not let strata in")
		}
		switch n := m.numeric(); {
		case m.command == "CAP":
			switch strings.ToUpper(m.param(1)) {
			case "LS":
				offered = append(offered, strings.Fields(m.last())...)
				if len(m.params) > 3 && m.param(2) == "*" { // the list goes on in a further line
					continue
				}
				mechanisms, sasl := capability(offered, "sasl")
				s.got(fmt.Sprintf("CAP LS: %d capabilities%s", len(offered), map[bool]string{true: ", a login (sasl) among them", false: ""}[sasl]))
				switch {
				case s.l.account == "":
					err = s.send("CAP END")
				case !sasl:
					err = fmt.Errorf("%w: %s offers no login (SASL), and this row names an account: clear the account, or ask the server's people how one logs in", sdk.ErrNotReady, s.l.name())
				case mechanisms != "" && !listed(mechanisms, "PLAIN"):
					err = fmt.Errorf("%w: %s offers no login by password (it lists %s), which is the one strata knows", sdk.ErrNotReady, s.l.name(), s.l.fit(mechanisms, 80))
				default:
					err = s.send("CAP REQ :sasl")
				}
			case "ACK":
				if s.l.account != "" && !asked && !loggedIn {
					s.got("CAP ACK " + s.l.fit(m.last(), 80))
					asked = true
					err = s.send("AUTHENTICATE PLAIN")
				}
			case "NAK":
				err = fmt.Errorf("%w: %s refuses the login it offers (CAP NAK)", sdk.ErrNotReady, s.l.name())
			}
		case m.command == "AUTHENTICATE" && asked && m.param(0) == "+":
			asked = false
			s.got("AUTHENTICATE +")
			if !s.l.secure {
				s.note("the password travels unencrypted: this row allows it")
			}
			err = s.authenticate()
		case n == 900: // RPL_LOGGEDIN
			s.got(m.shown(s.l))
		case n == 903: // RPL_SASLSUCCESS
			s.got(m.shown(s.l))
			loggedIn = true
			err = s.send("CAP END")
		case n == 902 || n == 904 || n == 905 || n == 906:
			s.got(m.shown(s.l))
			err = fmt.Errorf("%w: %s answered %s", sdk.ErrAuth, s.l.name(), m.shown(s.l))
		case n == 1: // RPL_WELCOME
			s.got(m.shown(s.l))
			if s.l.account != "" && !loggedIn {
				return fmt.Errorf("%w: %s knows no login (it let strata in without one), and this row names an account: clear the account, or ask the server's people how one logs in", sdk.ErrNotReady, s.l.name())
			}
			if s.nick = m.param(0); !sendable(s.nick) || len(s.nick) > nickLimit { // the nick is the server's to give
				s.nick = s.l.nick
			}
			return nil
		case n == 431 || n == 432 || n == 433 || n == 436 || n == 437:
			s.got(m.shown(s.l))
			what := "is taken there"
			if n == 431 || n == 432 {
				what = "is no nick that server takes"
			}
			err = fmt.Errorf("%w: the nick %s %s (%s answered %s): give the row another", sdk.ErrNotReady,
				s.l.fit(s.l.nick, nickLimit), what, s.l.name(), m.shown(s.l))
		case n >= 400 && n < 600 && n != 410 && n != 421 && n != 451:
			// 410, 421 and 451 are how servers say they do not know CAP; every other
			// error on the way in is a refusal.
			s.got(m.shown(s.l))
			err = fmt.Errorf("%s does not let strata in (%s)", s.l.name(), m.shown(s.l))
		}
		if err != nil {
			return err
		}
	}
}

// authenticate answers the server's "AUTHENTICATE +" with the login of SASL PLAIN (RFC
// 4616): the account's name twice and the password, apart by zero bytes, in base64 and
// in pieces of 400 characters; a last piece of exactly 400 is followed by "+".
func (s *session) authenticate() error {
	payload := base64.StdEncoding.EncodeToString([]byte(s.l.account + "\x00" + s.l.account + "\x00" + s.l.password))
	for {
		piece := payload
		if len(piece) > 400 {
			piece = payload[:400]
		}
		payload = payload[len(piece):]
		if err := s.sendAs("AUTHENTICATE "+piece, "AUTHENTICATE ***"); err != nil {
			return err
		}
		if len(piece) < 400 {
			return nil
		}
		if payload == "" {
			return s.sendAs("AUTHENTICATE +", "AUTHENTICATE +")
		}
	}
}

// capability looks a capability up in what a server offers, and returns its value: for
// "sasl" the mechanisms, where the server lists them ("sasl=PLAIN,EXTERNAL").
func capability(offered []string, name string) (value string, found bool) {
	for _, entry := range offered {
		key, value, _ := strings.Cut(entry, "=")
		if strings.EqualFold(key, name) {
			return value, true
		}
	}
	return "", false
}

// listed reports whether a word is in a list apart by commas.
func listed(list, word string) bool {
	for _, entry := range strings.Split(list, ",") {
		if strings.EqualFold(entry, word) {
			return true
		}
	}
	return false
}

// welcome reads what the server says of itself after its welcome, up to the end of its
// message of the day, and marks strata as a bot where the server has a mode for that
// (BOT=, IRCv3 "bot-mode"). A server that sends no end is not waited for long.
func (s *session) welcome() error {
	lines := 0
	for deadline := s.now().Add(motdPatience); ; {
		m, err := s.next(deadline)
		if errors.Is(err, errSilent) {
			break
		}
		if err != nil {
			return s.refused(err, "stopped answering")
		}
		n := m.numeric()
		if n == 5 { // RPL_ISUPPORT
			for _, token := range m.params[min(1, len(m.params)):] {
				switch key, value, _ := strings.Cut(token, "="); key {
				case "BOT":
					if len(value) == 1 && sendable(value) {
						s.botMode = value
					}
				case "CASEMAPPING":
					s.ascii = value == "ascii"
				}
			}
		}
		if n == 372 || n == 375 {
			lines++
		}
		if n == 376 || n == 422 { // the end of the message of the day, or that there is none
			break
		}
	}
	if lines > 0 {
		s.got(fmt.Sprintf("(its message of the day, %d lines)", lines))
	}
	if s.botMode == "" {
		return nil
	}
	s.note("this server has a mark for programs, and strata takes it")
	return s.send("MODE " + s.nick + " +" + s.botMode)
}

// join joins channels and returns, for each one that could not be joined, why. strata
// says nothing in a channel: it is there because a bot answers only whom it shares one
// with.
func (s *session) join(channels []string) (map[string]error, error) {
	refusals := map[string]error{}
	pending := map[string]string{} // folded name -> the name as the row has it
	for _, channel := range channels {
		if _, twice := pending[fold(channel, s.ascii)]; twice {
			continue
		}
		if err := s.send("JOIN " + channel); err != nil {
			return nil, err
		}
		pending[fold(channel, s.ascii)] = channel
	}
	for len(pending) > 0 {
		m, err := s.next(s.now().Add(stepPatience))
		if errors.Is(err, errSilent) {
			for folded, channel := range pending {
				if s.members[folded] == nil {
					refusals[folded] = fmt.Errorf("%s did not answer when strata asked to join %s: %w", s.l.name(), s.l.fit(channel, 80), context.DeadlineExceeded)
				}
			}
			break
		}
		if err != nil {
			return nil, s.refused(err, "stopped answering")
		}
		switch n := m.numeric(); {
		case m.command == "JOIN" && s.same(m.nick(), s.nick):
			folded := fold(m.param(0), s.ascii)
			if _, asked := pending[folded]; asked {
				s.got("joined " + s.l.fit(m.param(0), 80))
				s.members[folded] = map[string]bool{}
			}
		case n == 353 && len(m.params) >= 3: // RPL_NAMREPLY: me, a symbol, the channel, the names
			if in := s.members[fold(m.param(len(m.params)-2), s.ascii)]; in != nil {
				for _, name := range strings.Fields(m.last()) {
					in[fold(strings.TrimLeft(name, "~&@%+!."), s.ascii)] = true
				}
			}
		case n == 366: // RPL_ENDOFNAMES
			if folded := fold(m.param(1), s.ascii); s.members[folded] != nil {
				delete(pending, folded)
			}
		case n >= 400 && n < 600:
			for _, param := range m.params[min(1, len(m.params)):] {
				folded := fold(param, s.ascii)
				if channel, asked := pending[folded]; asked {
					s.got(m.shown(s.l))
					refusals[folded] = fmt.Errorf("%s does not let strata into %s (%s)%s", s.l.name(), s.l.fit(channel, 80), m.shown(s.l), joinHint(n))
					delete(pending, folded)
				}
			}
		}
	}
	return refusals, nil
}

// joinHint says what a refusal to join means for the row's owner. strata has no field
// for a channel's key and takes no invitation: such a bot cannot be asked.
func joinHint(numeric int) string {
	switch numeric {
	case 473:
		return ": the channel takes only whom it invited, and strata cannot be invited"
	case 475:
		return ": the channel wants a key, and strata has no place for one"
	case 477:
		return ": the channel takes only nicks that are registered there; give the row an account"
	case 474:
		return ": this nick or address is banned from the channel"
	}
	return ""
}

// quit says goodbye and hangs up. A session that is lost is only hung up.
func (s *session) quit() {
	if !s.lost && s.root.Err() == nil {
		// Goodbye is said also when the session ran out of time: the line may have to
		// wait its turn, and then the server gets a moment to hang up first.
		s.until = s.now().Add(linePenalty + quitPatience)
		if s.send("QUIT") == nil {
			for deadline := s.now().Add(quitPatience); ; {
				if _, err := s.next(deadline); err != nil {
					break
				}
			}
		}
	}
	s.close()
}

func (s *session) close() {
	s.lost = true
	if s.unhook != nil {
		s.unhook()
	}
	if s.conn != nil {
		s.conn.Close() // a connection that fails to close has nothing left to release
	}
}

// send sends one line, once the server's count of lines allows it.
func (s *session) send(line string) error { return s.sendAs(line, line) }

// sendAs sends a line and traces it as shown: a login is not shown as it is sent.
func (s *session) sendAs(line, shown string) error {
	switch {
	case s.lost:
		return fmt.Errorf("%w: the conversation with %s is over", sdk.ErrUnreachable, s.l.name())
	case s.root.Err() != nil:
		return fmt.Errorf("asking %s was cut short: %w", s.l.name(), context.Cause(s.root))
	case strings.ContainsAny(line, "\r\n\x00") || len(line) > sendLimit:
		// Everything sent was checked where it was read (row.go). This is the last gate.
		return fmt.Errorf("strata will not send %s a line that holds a line break or is longer than %d bytes", s.l.name(), sendLimit)
	}
	// A line that would have to wait beyond the end of the session is not waited for.
	wait := s.pace.before(s.now())
	if s.until.Sub(s.now()) <= wait {
		return fmt.Errorf("there was no time left to ask %s: %w", s.l.name(), context.DeadlineExceeded)
	}
	if err := s.pause(s.root, wait); err != nil {
		return fmt.Errorf("asking %s was cut short: %w", s.l.name(), err)
	}
	s.pace.count(s.now())
	if err := s.conn.SetDeadline(s.now().Add(min(s.until.Sub(s.now()), stepPatience))); err != nil {
		return s.broke(err)
	}
	if _, err := io.WriteString(s.conn, line+"\r\n"); err != nil {
		return s.lastWords(err)
	}
	s.sent(shown) // only what was sent is shown as sent
	return nil
}

// lastWords is called when a line could not be sent, and reads what the server said
// before it hung up. A server that turns a client away says one line and closes: the
// lines strata sends after that meet a closed connection and fail, while the server's
// word still waits to be read. Without it the row would fail as "ended the connection",
// and a wish for quiet would go unheard.
func (s *session) lastWords(sendErr error) error {
	if s.closing || s.root.Err() != nil || sdk.ReasonOf(sendErr) == sdk.ReasonTimeout {
		return s.broke(sendErr)
	}
	s.closing = true
	for deadline := s.now().Add(quitPatience); ; {
		_, err := s.next(deadline)
		var link *closed
		if errors.As(err, &link) {
			return s.refused(err, "")
		}
		if err != nil {
			return s.broke(sendErr)
		}
	}
}

// next returns the next message of the server, read before the deadline or the end of the
// session, whichever comes first. A PING is answered here, at any time, and a link the
// server closes with a word ends the session with that word. errSilent says that nothing
// came in time.
func (s *session) next(deadline time.Time) (message, error) {
	for {
		line, err := s.line(deadline)
		if err != nil {
			return message{}, err
		}
		m, ok := parse(line)
		if !ok {
			continue
		}
		switch m.command {
		case "PING":
			s.got("PING")
			if err := s.sendAs("PONG :"+m.last(), "PONG"); err != nil {
				return message{}, err
			}
			continue
		case "ERROR":
			s.lost = true
			words := s.l.fit(readable(m.last()), 300)
			s.got("ERROR " + words)
			return message{}, &closed{words: words}
		}
		for i, p := range m.params {
			m.params[i] = readable(p)
		}
		if m.command == "NICK" && s.nick != "" && s.same(m.nick(), s.nick) && sendable(m.param(0)) {
			s.nick = m.param(0) // a server can give a client another nick, and speaks to it under that one
			continue
		}
		if m.numeric() == 263 { // RPL_TRYAGAIN: the server did not do what was asked, and wants time
			s.got(m.shown(s.l))
			rest(s.host, s.out, s.l.addr(), s.l.name(), busyRest)
			return message{}, sdk.Busy(busyRest, "%s asked strata to wait a while and try again (%s)", s.l.name(), m.shown(s.l))
		}
		return m, nil
	}
}

// line reads one line without its line ending.
func (s *session) line(deadline time.Time) (string, error) {
	switch {
	case s.lost:
		return "", fmt.Errorf("%w: the conversation with %s is over", sdk.ErrUnreachable, s.l.name())
	case s.root.Err() != nil:
		return "", fmt.Errorf("asking %s was cut short: %w", s.l.name(), context.Cause(s.root))
	}
	if deadline.After(s.until) {
		deadline = s.until
	}
	if !deadline.After(s.now()) {
		return "", errSilent
	}
	if err := s.conn.SetDeadline(deadline); err != nil {
		return "", s.broke(err)
	}
	chunk, err := s.r.ReadSlice('\n')
	s.read += len(chunk)
	switch {
	case s.read > readLimit:
		s.lost = true
		return "", fmt.Errorf("%s sent more than strata reads in one conversation", s.l.name())
	case err == nil && len(s.partial)+len(chunk) <= lineLimit:
		line := strings.TrimRight(string(s.partial)+string(chunk), "\r\n")
		s.partial = s.partial[:0]
		return line, nil
	case err == nil || errors.Is(err, bufio.ErrBufferFull) || len(s.partial)+len(chunk) > lineLimit:
		s.lost = true
		return "", fmt.Errorf("%s sent a line longer than strata reads", s.l.name())
	case s.root.Err() == nil && sdk.ReasonOf(err) == sdk.ReasonTimeout:
		// The read ran out. What came of a line that has not ended is kept for the next
		// read.
		s.partial = append(s.partial, chunk...)
		return "", errSilent
	}
	return "", s.broke(err)
}

// broke turns a failure of the connection into what happened, for people.
func (s *session) broke(err error) error {
	s.lost = true
	switch {
	case s.root.Err() != nil:
		return fmt.Errorf("asking %s was cut short: %w", s.l.name(), context.Cause(s.root))
	case sdk.ReasonOf(err) == sdk.ReasonTimeout:
		return fmt.Errorf("%s stopped taking what strata sends: %w", s.l.name(), context.DeadlineExceeded)
	default:
		return fmt.Errorf("%w: %s ended the connection", sdk.ErrUnreachable, s.l.name())
	}
}

// refused turns what ended a step into the error to report: silence into a deadline that
// passed, a link the server closed into its words, and a link closed for a flood, or at
// the door for too many connections, into a server that is left alone for a while.
func (s *session) refused(err error, silence string) error {
	var link *closed
	var away time.Duration
	if errors.As(err, &link) && s.nick == "" {
		away, _ = turnedAway(link.words)
	}
	switch {
	case errors.Is(err, errSilent):
		s.lost = true // a server that stopped in the middle of a step is not said goodbye to
		return fmt.Errorf("%s %s: %w", s.l.name(), silence, context.DeadlineExceeded)
	case errors.As(err, &link) && flooded(link.words):
		rest(s.host, s.out, s.l.addr(), s.l.name(), floodRest)
		return sdk.Busy(floodRest, "%s hung up on strata for sending too much (%s)", s.l.name(), link.words)
	case away > 0:
		// Said at the door, before the welcome: this address has too many connections
		// there, or comes too often.
		rest(s.host, s.out, s.l.addr(), s.l.name(), away)
		return sdk.Busy(away, "%s turned strata away at the door (%s): it is left alone for %s", s.l.name(), link.words, spell(away))
	case errors.As(err, &link) && s.nick == "" && s.l.account == "" && wantsLogin(link.words):
		return fmt.Errorf("%w: %s lets in only whom it knows (%s): give the row an account there and its password", sdk.ErrNotReady, s.l.name(), link.words)
	case errors.As(err, &link):
		return fmt.Errorf("%s closed the connection (%s)", s.l.name(), link.words)
	}
	return err
}

// wantsLogin reports whether the words a server turned strata away with ask for a login:
// Ergo's are "You must log in with SASL to join this server".
func wantsLogin(words string) bool {
	words = strings.ToLower(words)
	return strings.Contains(words, "sasl") || strings.Contains(words, "log in") || strings.Contains(words, "registered")
}

// shown is a message as a trace or an error repeats it: its number or command and its
// words, without the nick it is addressed to, fit to show to who asked as l.
func (m message) shown(l login) string {
	said := m.command
	if words := l.fit(strings.Join(m.params[min(1, len(m.params)):], " "), 200); words != "" {
		said += " " + words
	}
	return said
}

// sent, got and note trace one step of the conversation. Everything reaches the trace
// through login.fit: masked, then cut.
func (s *session) sent(text string) { s.out.Trace("> " + s.l.name() + ": " + s.l.fit(text, 300)) }
func (s *session) got(text string)  { s.out.Trace("< " + s.l.name() + ": " + s.l.fit(text, 400)) }
func (s *session) note(text string) {
	s.out.Trace("> " + s.l.name() + ": (" + s.l.fit(text, 300) + ")")
}

// number reads a count of bytes or a pack's number: digits and nothing else.
func number(text string) (int64, bool) {
	if text == "" || len(text) > 18 {
		return 0, false
	}
	n, err := strconv.ParseInt(text, 10, 64)
	return n, err == nil && n >= 0 && strings.TrimLeft(text, "0123456789") == ""
}
