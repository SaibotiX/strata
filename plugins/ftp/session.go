package ftp

// One conversation with an FTP server: connect, be greeted, ask what it offers, encrypt,
// log in, ask, quit. The commands are those of RFC 959, FEAT and OPTS of RFC 2389, AUTH
// TLS of RFC 4217 and HOST of RFC 7151.
//
// A server is not trusted to keep to them. Every line and every reply has a length limit,
// every exchange a deadline, and a conversation that got out of step is given up (lost)
// and never resumed.
//
// A deadline is a moment on the host's clock, Host.Now plus the patience an exchange
// gets: the host is who enforces it, also where the plugin runs in a sandbox with no
// clock of its own. The caller's context only says when to give up at once.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	replyPatience = 8 * time.Second  // for one command and its reply, and for the TLS handshake
	hashPatience  = 15 * time.Second // for HASH, which makes the server read a whole file
	quitPatience  = 2 * time.Second
	// talkPatience is what one server gets in all, a second connection included: the core
	// gives a whole call 45 seconds.
	talkPatience = 35 * time.Second
)

// errNoEncryption says a login with a password was not tried, because the connection
// could not be encrypted. forRow adds what the owner of a row can do about it.
var errNoEncryption = errors.New("strata sends a password only over an encrypted connection")

// errOwnCertificate says a login with a password was not tried, because the server shows
// a certificate nobody vouches for and the user did not say that it makes its own. forRow
// adds what the owner of a row can do about it.
var errOwnCertificate = errors.New("strata sends a password under a certificate nobody vouches for only where the folder says that the server makes its own")

// plainly asks for the conversation to be held once more without encryption: the login
// carries no password to protect, or the user allowed that, and this server could not be
// asked encrypted.
type plainly struct{ why string }

func (p *plainly) Error() string { return p.why }

// session is one conversation. It is used by one goroutine.
type session struct {
	t      target
	host   sdk.Host
	root   context.Context // the caller's context: when it ends, the server is not to blame
	conn   sdk.Conn
	r      *bufio.Reader
	out    sdk.Sink
	feat   map[string]string // feature in upper case -> the rest of its line; nil: the server lists none
	secure bool              // the connection is encrypted
	lost   bool              // the conversation is over or out of step
	// entering holds from the greeting until the login is complete or given up. A 421
	// heard meanwhile is said instead of serving: the server's wish to be left alone
	// (quiet.go).
	entering bool
	until    time.Time   // when the conversation must end, on the host's clock; zero: no such end
	unhook   func() bool // stops watching for the caller's cancellation

	// What the conversation learned, for path.go.
	noMLST  bool                  // the server lists MLST and does not know it
	binary  int8                  // TYPE I: 0 not asked, 1 set, -1 refused
	start   string                // the directory the login starts in, absolute; "" until asked
	lostAt  bool                  // the server does not say where the login starts
	entered map[string]bool       // directory -> whether CWD into it was allowed
	inside  map[string]bool       // directory -> whether a 550 about something in it is proof
	hasher  string                // the hash the server computes now, as it writes it; "-" when none is of use
	looked  map[string]entry      // path as asked -> what the server answered about it
	hashed  map[string][]sdk.Name // path as asked -> the names the server stated for it
}

// connect opens a conversation and brings it to where questions can be asked: greeted,
// encrypted if the server can, logged in. Where the encryption cannot be had and the
// login may go without, it connects a second time and leaves encryption alone.
//
// Every conversation begins here, so here a server that asked to be left alone is left
// alone: it is not connected to before the time it named.
func (n *network) connect(ctx context.Context, out sdk.Sink, t target) (*session, error) {
	if wait := resting(n.host, out, t); wait > 0 {
		sdk.Tracef(out, "%s is not asked: it wanted to be left alone, for another %s.", t.name(), wait)
		return nil, sdk.Busy(wait, "%s asked to be left alone for another %s", t.name(), wait)
	}
	until := n.host.Now().Add(talkPatience)
	s, err := dial(ctx, n.host, t, out, until, true)
	var again *plainly
	if errors.As(err, &again) {
		sdk.Tracef(out, "> %s: (%s; strata connects once more and leaves encryption alone)", t.name(), again.why)
		s, err = dial(ctx, n.host, t, out, until, false)
	}
	return s, err
}

func dial(ctx context.Context, host sdk.Host, t target, out sdk.Sink, until time.Time, encrypt bool) (*session, error) {
	s := &session{t: t, host: host, root: ctx, out: out, until: until, entered: map[string]bool{}, inside: map[string]bool{},
		looked: map[string]entry{}, hashed: map[string][]sdk.Name{}}
	s.sent("connect to " + t.addr())
	// Connecting has no connection yet to set a deadline on: the Host bounds the attempt.
	conn, err := host.Dial(ctx, t.addr(), sdk.Security{Mode: sdk.Plain})
	if err != nil {
		s.got(err.Error())
		return nil, err
	}
	s.conn, s.r = conn, bufio.NewReaderSize(conn, lineLimit)
	s.watch()
	defer func() {
		if recovered := recover(); recovered != nil {
			s.close()        // a conversation that broke the plugin is only hung up
			panic(recovered) // and the fault goes on to whoever guards this goroutine
		}
	}()
	if err := s.begin(encrypt); err != nil {
		s.quit()
		return nil, err
	}
	return s, nil
}

// watch closes the connection the moment the caller gives up, which ends a read that
// waits for a server. It runs on a goroutine of its own, which the core does not guard.
func (s *session) watch() {
	conn, out, name := s.conn, s.out, s.t.name()
	s.unhook = context.AfterFunc(s.root, func() {
		defer func() {
			if fault := recover(); fault != nil {
				out.Failed("", fmt.Errorf("the ftp plugin broke while hanging up on %s (%v): a fault in the plugin", name, fault))
			}
		}()
		conn.Close()
	})
}

// begin takes the conversation from the greeting to where questions can be asked.
func (s *session) begin(encrypt bool) error {
	s.entering = true
	err := s.arrive(encrypt)
	s.entering = false
	if err != nil {
		return err
	}
	if s.feat == nil { // some servers say what they offer only to who is logged in
		if err := s.features(); err != nil {
			return err
		}
	}
	// RFC 2640 needs no command for UTF-8 names; servers older than it want this one.
	// Its answer changes nothing: some servers list UTF8 and answer 504.
	if _, listed := s.feat["UTF8"]; listed {
		if _, err := s.ask(replyPatience, "OPTS UTF8 ON"); err != nil {
			return err
		}
	}
	return nil
}

// arrive is the part of a conversation in which a server lets strata in or does not: the
// greeting, what it offers, the encryption, its name, the login.
func (s *session) arrive(encrypt bool) error {
	if err := s.arm(replyPatience); err != nil {
		return err
	}
	greeting, err := s.read()
	if err != nil {
		return err
	}
	s.got(greeting.text(s.t))
	switch greeting.code {
	case 220:
	case 120: // "Service ready in nnn minutes" (RFC 959 section 4.2.2)
		s.lost = true
		wait := minutes(greeting)
		s.rest(wait)
		return sdk.Busy(wait, "%s is not ready yet (%s)", s.t.name(), s.said(greeting))
	case 421:
		s.lost = true
		s.rest(0)
		return sdk.Busy(0, "%s takes no more connections right now (%s)", s.t.name(), s.said(greeting))
	default:
		s.lost = true
		return fmt.Errorf("%s refuses the connection (%s)", s.t.name(), s.said(greeting))
	}
	if err := s.features(); err != nil {
		return err
	}
	// A password is protected whatever the server lists: AUTH TLS is tried even where
	// FEAT is silent about it. A guest is only upgraded where the server offers it.
	if encrypt && (s.t.password != "" || s.offers("AUTH", "TLS")) {
		if err := s.encrypt(); err != nil {
			return err
		}
	}
	if s.t.password != "" && !s.secure && !s.t.plain {
		return fmt.Errorf("%s offers no encryption: %w", s.t.name(), errNoEncryption)
	}
	// A server that holds several names is told which one is meant (RFC 7151), after the
	// upgrade and before the login. One that refuses the name is asked as by a client that
	// never heard of HOST: such servers go on, as some public servers do.
	if _, listed := s.feat["HOST"]; listed {
		r, err := s.ask(replyPatience, "HOST "+bracketed(s.t.host))
		if err != nil {
			return err
		}
		if r.code/100 != 2 {
			s.note("the server does not know itself by this name; strata goes on without it")
		}
	}
	return s.login()
}

// features asks what the server offers (RFC 2389). A server that does not know the
// command, or keeps the answer for who is logged in, leaves nothing known.
func (s *session) features() error {
	r, err := s.ask(replyPatience, "FEAT")
	if err != nil || r.code != 211 {
		return err
	}
	s.feat = map[string]string{}
	var listed []string
	for _, line := range r.inner() {
		name, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		if name = strings.ToUpper(name); name == "" {
			continue
		}
		if before, twice := s.feat[name]; twice { // "AUTH SSL" and "AUTH TLS" on two lines
			rest = before + ";" + rest
		}
		s.feat[name] = rest
		listed = append(listed, s.t.fit(line, 80))
	}
	if len(listed) > 0 {
		s.got("(it offers: " + strings.Join(listed, ", ") + ")") // got masks the whole once more, and cuts it
	}
	return nil
}

// offers reports whether the server lists a feature with a word among its arguments,
// which servers separate by semicolons or spaces: "AUTH TLS", "AUTH TLS;SSL;".
func (s *session) offers(feature, word string) bool {
	args := strings.FieldsFunc(s.feat[feature], func(r rune) bool { return r == ';' || r == ' ' || r == ',' })
	for _, arg := range args {
		if strings.EqualFold(strings.TrimSuffix(arg, "*"), word) {
			return true
		}
	}
	return false
}

// encrypt upgrades the connection (RFC 4217 section 4). PBSZ and PROT are not sent: they
// protect the data connection, and strata opens none.
//
// A server that answers anything but 234 has not started a handshake, and the connection
// goes on as it was: some servers list AUTH TLS and refuse it. A
// handshake that fails leaves a connection nobody can use.
//
// The handshake takes whatever certificate the server shows, and know then decides whether
// that is enough: one handshake is all a connection has, so a server that makes its own
// certificate could not be asked a second time in another mode.
func (s *session) encrypt() error {
	r, err := s.ask(replyPatience, "AUTH TLS")
	if err != nil || r.code != 234 {
		return err
	}
	// The host swaps the connection while it upgrades it, so nothing else may touch it
	// meanwhile: the watch for the caller giving up is taken off and put back after.
	if !s.unhook() {
		return s.broke(context.Cause(s.root))
	}
	if err := s.arm(replyPatience); err != nil {
		s.watch()
		return err
	}
	err = s.conn.StartTLS(s.root, sdk.Security{Mode: sdk.Unverified})
	s.watch()
	if err != nil {
		s.lost = true
		s.got(err.Error())
		if s.t.password == "" || s.t.plain {
			return &plainly{why: "the encryption of " + s.t.name() + " could not be started"}
		}
		return fmt.Errorf("the encryption of %s could not be started, so the password was not sent: %w", s.t.name(), err)
	}
	// Whatever arrived before the upgrade was not protected and is thrown away.
	s.r = bufio.NewReaderSize(s.conn, lineLimit)
	if err := s.know(); err != nil {
		s.lost = true // nothing is sent to a server that is not trusted, not even a goodbye
		s.note(s.t.mask(err.Error()))
		return err
	}
	s.secure = true
	return nil
}

// know decides, before anything is sent on the encrypted connection, whether its far end
// is the server that is meant. A certificate the public authorities vouch for is enough.
// One of the server's own making is taken by trust on first use (sdk.FirstUse): the first
// is kept until it ends, and another one before that is refused, for a guest too, and
// with no second connection in plain, which would make the refusal worth nothing. A
// password goes under such a certificate only where the user said that the server makes
// its own, or allowed the login without encryption, which is less: whoever answers a
// first connection would otherwise be handed it.
func (s *session) know() error {
	shown, encrypted := s.conn.Certificate()
	if !encrypted {
		return fmt.Errorf("%w: %s did not show a certificate", sdk.ErrUnreachable, s.t.name())
	}
	if shown.Vouched {
		s.note("the connection is encrypted from here on")
		return nil
	}
	mark := shown.Fingerprint
	if len(mark) > 16 {
		mark = mark[:16] + "…"
	}
	if s.t.password != "" && !s.t.own && !s.t.plain {
		return fmt.Errorf("%s shows a certificate of its own making (SHA-256 %s), so the password was not sent: %w",
			s.t.name(), mark, errOwnCertificate)
	}
	since, err := sdk.FirstUse(s.host, s.t.addr(), s.conn)
	if err != nil {
		return err
	}
	s.note(fmt.Sprintf("the connection is encrypted from here on, under a certificate of the server's own making "+
		"(SHA-256 %s), known since %s, which ends on %s", mark, since.UTC().Format(time.DateOnly), shown.NotAfter.UTC().Format(time.DateOnly)))
	return nil
}

// login sends the user name and, if the server asks for one, the password. A guest is
// "anonymous" with the password "strata": the convention asks who is calling, and that is
// all there is to say.
func (s *session) login() error {
	user := s.t.user
	if user == "" {
		user = "anonymous"
	}
	r, err := s.ask(replyPatience, "USER "+user)
	if err == nil && r.code == 331 {
		password := s.t.password
		switch {
		case password != "":
			if !s.secure {
				s.note("the password travels unencrypted: this folder allows it")
			}
		case s.t.guest():
			password = "strata"
		default:
			return fmt.Errorf("%w: %s asks for a password for this login, and none was given", sdk.ErrAuth, s.t.name())
		}
		r, err = s.ask(replyPatience, "PASS "+password)
	}
	switch {
	case err != nil:
		return err
	case r.code == 230 || r.code == 202:
		return nil
	case r.code == 332:
		return fmt.Errorf("%w: %s wants an account name on top of the login (%s), which strata cannot give", sdk.ErrAuth, s.t.name(), s.said(r))
	case r.code == 530 && s.secure && s.t.guest():
		// Some servers refuse guests on an encrypted connection unless set up otherwise,
		// with a 530 that says so; the reason is in their words alone, so every guest refused under encryption gets the second try.
		return &plainly{why: s.t.name() + " refuses a guest on an encrypted connection"}
	case r.code == 530:
		return fmt.Errorf("%w: %s answered %s", sdk.ErrAuth, s.t.name(), s.said(r))
	default:
		return fmt.Errorf("%s answered %s to the login", s.t.name(), s.said(r))
	}
}

// quit says goodbye and hangs up. A conversation that is lost is only hung up.
func (s *session) quit() {
	if !s.lost && s.root.Err() == nil {
		s.until = time.Time{} // goodbye is said also when the conversation ran out of time
		s.ask(quitPatience, "QUIT")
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

// ask sends one command and returns its reply. A 421 ends the conversation whatever was
// asked: the server is about to hang up (RFC 959 section 4.2.2). Before the login is
// complete that is a server that lets nobody in right now, and it is left alone for a
// while; later it is the end of this conversation alone, and nothing is kept.
func (s *session) ask(patience time.Duration, command string) (reply, error) {
	if err := s.ready(); err != nil {
		return reply{}, err
	}
	// Everything sent was checked where it was read (address.go). This is the last gate.
	if sendable(command) != nil {
		return reply{}, fmt.Errorf("strata will not send %s a command with a line break in it", s.t.name())
	}
	if err := s.arm(patience); err != nil {
		return reply{}, err
	}
	s.sent(command)
	if _, err := io.WriteString(s.conn, command+"\r\n"); err != nil {
		return reply{}, s.broke(err)
	}
	r, err := s.read()
	if err != nil {
		return reply{}, err
	}
	s.got(r.text(s.t))
	if r.code == 421 {
		s.lost = true
		if s.entering {
			s.rest(0)
		}
		return reply{}, sdk.Busy(0, "%s ended the conversation (%s)", s.t.name(), s.said(r))
	}
	return r, nil
}

// read reads one reply.
func (s *session) read() (reply, error) {
	line, err := s.line()
	if err != nil {
		return reply{}, err
	}
	code, more, text, ok := status(line)
	if !ok {
		s.lost = true
		return reply{}, fmt.Errorf("%s does not answer like an FTP server", s.t.name())
	}
	r := reply{code: code, lines: []string{text}}
	for size := len(line); more; {
		if line, err = s.line(); err != nil {
			return reply{}, err
		}
		if size += len(line) + 2; size > replyLimit {
			s.lost = true
			return reply{}, fmt.Errorf("%s sent a reply longer than strata reads", s.t.name())
		}
		if last, further, text, ok := status(line); ok && last == code && !further {
			r.lines = append(r.lines, text)
			break
		}
		r.lines = append(r.lines, string(line))
	}
	return r, nil
}

// line reads one line without its line ending and without Telnet's commands. The slice is
// valid until the next read.
func (s *session) line() ([]byte, error) {
	line, err := s.r.ReadSlice('\n')
	if err != nil {
		return nil, s.broke(err)
	}
	line = line[:len(line)-1]
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	return untelnet(line), nil
}

// ready says whether another command may be sent. When it may not, nothing was sent and
// the conversation stays in step.
func (s *session) ready() error {
	switch {
	case s.lost:
		return fmt.Errorf("%w: the conversation with %s is over", sdk.ErrUnreachable, s.t.name())
	case s.root.Err() != nil:
		return fmt.Errorf("asking %s was cut short: %w", s.t.name(), context.Cause(s.root))
	case !s.until.IsZero() && !s.host.Now().Before(s.until):
		return fmt.Errorf("there was no time left to ask %s: %w", s.t.name(), context.DeadlineExceeded)
	}
	return nil
}

// arm sets the deadline of the next exchange: patience from now on the host's clock, or
// the end of the conversation if that comes first.
func (s *session) arm(patience time.Duration) error {
	deadline := s.host.Now().Add(patience)
	if !s.until.IsZero() && s.until.Before(deadline) {
		deadline = s.until
	}
	if err := s.conn.SetDeadline(deadline); err != nil {
		return s.broke(err)
	}
	return nil
}

// broke turns a failure of the connection into what happened, for people.
func (s *session) broke(err error) error {
	s.lost = true
	var timeout interface{ Timeout() bool }
	switch {
	case s.root.Err() != nil:
		return fmt.Errorf("asking %s was cut short: %w", s.t.name(), context.Cause(s.root))
	case errors.Is(err, bufio.ErrBufferFull):
		return fmt.Errorf("%s sent a line longer than strata reads", s.t.name())
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()):
		return fmt.Errorf("%s stopped answering: %w", s.t.name(), context.DeadlineExceeded)
	default:
		return fmt.Errorf("%w: %s ended the connection", sdk.ErrUnreachable, s.t.name())
	}
}

// refused turns a reply that settles nothing into the error to report.
func (s *session) refused(r reply, command string) error {
	switch {
	case r.code == 530 || r.code == 532:
		return fmt.Errorf("%w: %s wants another login for this (%s)", sdk.ErrAuth, s.t.name(), s.said(r))
	case r.code/100 == 4: // "the action did not take place, but the error is temporary" (RFC 959 section 4.2.1)
		return sdk.Busy(0, "%s could not answer %s right now (%s)", s.t.name(), command, s.said(r))
	default:
		return fmt.Errorf("%s answered %s to %s", s.t.name(), s.said(r), command)
	}
}

// minutes reads the wait out of "120 Service ready in nnn minutes": the one number the
// standard puts into that reply. A server cannot ask for more than a day.
func minutes(r reply) time.Duration {
	for _, word := range strings.Fields(r.lines[len(r.lines)-1]) {
		if n, err := strconv.Atoi(word); err == nil && n > 0 {
			return time.Duration(min(n, 24*60)) * time.Minute
		}
	}
	return 0
}

// sent, got and note trace one step of the conversation. What strata sent and what it
// was told reach the trace through target.fit and no other way: masked, then cut. So a
// login of the user's shows as "USER ***" and "PASS ***", and a guest's as it is sent:
// "USER anonymous" and "PASS strata" are nobody's secret. got masks once more what was
// masked piece by piece, the lines of FEAT, for a secret that only the pieces put
// together. A note is strata's own words, with a path made fit by target.show.
func (s *session) sent(text string) { s.out.Trace("> " + s.t.name() + ": " + s.t.fit(text, 300)) }
func (s *session) got(text string)  { s.out.Trace("< " + s.t.name() + ": " + s.t.fit(text, 500)) }
func (s *session) note(text string) { s.out.Trace("> " + s.t.name() + ": (" + text + ")") }

// said is a reply as an error repeats it.
func (s *session) said(r reply) string { return r.text(s.t) }
