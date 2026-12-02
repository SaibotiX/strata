package usenet

// One conversation with a news server: connect, greet, encrypt, log in, ask, quit. The
// commands are those of RFC 3977, STARTTLS of RFC 4642 and AUTHINFO USER/PASS of RFC 4643.
//
// A server is not trusted to keep to them. Every line and every multi-line answer has a
// length limit, every exchange a deadline, and a conversation that got out of step is given
// up (lost) and never resumed.
//
// A deadline is a moment on the host's clock, Host.Now plus the patience an exchange gets:
// the host is who enforces it, also where the plugin runs in a sandbox with no clock of its
// own. The caller's context only says when to give up at once.

import (
	"bufio"
	"bytes"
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
	lineLimit = 64 << 10  // the longest line read; a status line has at most 512 octets (section 3.1)
	capsLimit = 64 << 10  // the most read of a capability list
	headLimit = 256 << 10 // the most read of one article's header
	overLimit = 8 << 20   // the most read of one header listing

	openPatience  = 10 * time.Second // to connect, be greeted, encrypt and log in
	replyPatience = 8 * time.Second  // for a command with a one-line answer, or a pipeline of them
	blockPatience = 15 * time.Second // for a command with a multi-line answer
	quitPatience  = 2 * time.Second

	// A pipeline sends commands before reading their answers. It stays below the 4 k
	// octets RFC 3977 section 3.5 names as safe from a deadlock between both directions.
	pipelineBytes = 3500
	pipelineCount = 32
)

// errTooLarge says a multi-line answer was longer than strata reads.
var errTooLarge = errors.New("the answer is larger than strata reads")

// reply is the first line of an answer.
type reply struct {
	code int
	args []string // the words after the code
	text string   // the whole line, readable and free of the account's name and password
}

// session is one conversation. It is used by one goroutine at a time.
type session struct {
	srv     server
	host    sdk.Host
	root    context.Context // the caller's context: when it ends, the server is not to blame
	conn    sdk.Conn
	r       *bufio.Reader
	out     sdk.Sink
	caps    map[string][]string // capability label -> arguments, upper case; nil when the server lists none
	xover   bool                // the server knows the header listing only as XOVER (RFC 2980)
	lost    bool                // the conversation is over or out of step
	until   time.Time           // when the present stage of work must end, on the host's clock; zero: no such end
	opening bool                // the stage is the opening: its time is all the server's to answer in
	unhook  func() bool         // stops watching for the caller's cancellation
	release func()              // gives the connection slot back
}

// connect opens a conversation and brings it to the point where questions can be asked:
// greeted, switched to reader mode if the server asks for that, encrypted and logged in.
//
// Every conversation begins here, so here a server that let nobody in is left alone until
// its time (kept.go).
func connect(ctx context.Context, host sdk.Host, srv server, out sdk.Sink) (*session, error) {
	if wait := resting(host, srv, out); wait > 0 {
		sdk.Tracef(out, "%s is not asked: it wanted to be left alone, for another %s.", srv.host, wait)
		return nil, sdk.Busy(wait, "%s asked to be left alone for another %s", srv.host, wait)
	}
	s := &session{srv: srv, host: host, root: ctx, out: out, until: host.Now().Add(openPatience), opening: true}
	mode, how := sdk.TLS, "encrypted"
	switch {
	case !srv.encrypted:
		mode, how = sdk.Plain, "not encrypted"
	case srv.startTLS():
		mode, how = sdk.Plain, "encryption follows"
	}
	s.sent("connect to " + srv.addr() + " (" + how + ")")
	// Connecting has no connection yet to set a deadline on: the Host bounds the attempt.
	conn, err := host.Dial(ctx, srv.addr(), sdk.Security{Mode: mode})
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
	if err := s.begin(); err != nil {
		s.quit()
		return nil, err
	}
	s.until, s.opening = time.Time{}, false
	return s, nil
}

// watch closes the connection the moment the caller gives up, which ends a read that
// waits for a server.
func (s *session) watch() {
	conn, out, id := s.conn, s.out, s.srv.id
	s.unhook = context.AfterFunc(s.root, func() {
		defer contain(out, id)
		conn.Close()
	})
}

func (s *session) begin() error {
	if err := s.arm(openPatience); err != nil {
		return err
	}
	greeting, err := s.status()
	if err != nil {
		return err
	}
	s.got(greeting.text)
	switch {
	case greeting.code == 200 || greeting.code == 201:
	case greeting.code == 400, greeting.code == 502 && tooMany(greeting.text):
		s.lost = true
		s.rest()
		return sdk.Busy(0, "%s takes no more connections right now (%s)", s.srv.host, greeting.text)
	case greeting.code == 502:
		s.lost = true
		return fmt.Errorf("%s refuses the connection (%s)", s.srv.host, greeting.text)
	default:
		s.lost = true
		return fmt.Errorf("%s does not answer like a news server", s.srv.host)
	}
	if err := s.capabilities(); err != nil {
		return err
	}
	// A server that also relays news wants to be told that a reader is calling, before
	// any encryption or login (RFC 3977 section 5.3, RFC 4642 section 2.2.2).
	if _, switching := s.caps["MODE-READER"]; switching {
		r, err := s.ask(replyPatience, "MODE READER")
		if err != nil {
			return err
		}
		if r.code != 200 && r.code != 201 {
			return s.refused(r, "MODE READER")
		}
		if err := s.capabilities(); err != nil {
			return err
		}
	}
	if s.srv.startTLS() {
		if err := s.encrypt(); err != nil {
			return err
		}
	}
	return s.login()
}

// encrypt upgrades the connection with STARTTLS. The user asked for encryption, so a
// server that cannot give it ends the conversation: the password is never sent in the clear.
func (s *session) encrypt() error {
	if _, offered := s.caps["STARTTLS"]; s.caps != nil && !offered {
		return fmt.Errorf("%w: %s offers no encryption on port %d; try port %s, or switch Encrypted off if your provider has none",
			sdk.ErrNotReady, s.srv.host, s.srv.port, defaultPort)
	}
	r, err := s.ask(replyPatience, "STARTTLS")
	if err != nil {
		return err
	}
	if r.code != 382 {
		return fmt.Errorf("%w: %s does not encrypt on port %d (%s); try port %s",
			sdk.ErrNotReady, s.srv.host, s.srv.port, r.text, defaultPort)
	}
	// The host swaps the connection while it upgrades it, so nothing else may touch it
	// meanwhile: the watch for the caller giving up is taken off and put back after. If
	// it has fired already, the connection is being closed.
	if !s.unhook() {
		return s.broke(context.Cause(s.root))
	}
	err = s.conn.StartTLS(s.root, sdk.Security{Mode: sdk.TLS}) // the Host bounds the handshake
	s.watch()
	if err != nil {
		s.lost = true
		s.got(err.Error())
		return err
	}
	// Whatever arrived before the upgrade was not protected and is thrown away, and
	// so is what the server said about itself (RFC 4642 section 2.2.2).
	s.r = bufio.NewReaderSize(s.conn, lineLimit)
	s.sent("(the connection is encrypted from here on)")
	return s.capabilities()
}

// login sends the user name and password, if the row has a user name.
func (s *session) login() error {
	if s.srv.user == "" {
		return nil
	}
	// A capability list that names AUTHINFO without USER forbids the command in the
	// present state (RFC 4643 section 2.1).
	if ways, listed := s.caps["AUTHINFO"]; listed && !contains(ways, "USER") {
		if !s.srv.encrypted {
			return fmt.Errorf("%w: %s takes a password only over an encrypted connection; switch Encrypted on", sdk.ErrNotReady, s.srv.host)
		}
		return fmt.Errorf("%s offers no login with user name and password", s.srv.host)
	}
	if !s.srv.encrypted {
		s.sent("(the password travels unencrypted: Encrypted is switched off)")
	}
	if strings.ContainsAny(s.srv.user+s.srv.password, " \t") {
		s.sent("(the user name or password contains a space; some servers stop reading there)")
	}
	r, err := s.ask(replyPatience, "AUTHINFO USER "+s.srv.user)
	if err != nil {
		return err
	}
	if r.code == 381 {
		if s.srv.password == "" {
			return fmt.Errorf("%w: %s asks for a password; fill it in", sdk.ErrNotReady, s.srv.host)
		}
		if r, err = s.ask(replyPatience, "AUTHINFO PASS "+s.srv.password); err != nil {
			return err
		}
	}
	switch {
	case r.code == 281:
		return nil
	case r.code == 483:
		return fmt.Errorf("%w: %s wants an encrypted connection before the login; switch Encrypted on", sdk.ErrNotReady, s.srv.host)
	case tooMany(r.text):
		s.rest()
		return sdk.Busy(0, "%s allows your account no more connections right now (%s)", s.srv.host, r.text)
	default:
		return fmt.Errorf("%w: %s answered %s", sdk.ErrAuth, s.srv.host, r.text)
	}
}

// capabilities asks what the server offers (RFC 3977 section 5.2). A server from before
// that standard does not know the command; then nothing is known about it.
func (s *session) capabilities() error {
	r, err := s.ask(blockPatience, "CAPABILITIES")
	if err != nil {
		return err
	}
	s.caps = nil
	if r.code != 101 {
		return nil
	}
	caps := map[string][]string{}
	var listed []string
	err = s.block(capsLimit, func(line []byte) error {
		entry := headerText(line)
		if fields := strings.Fields(strings.ToUpper(entry)); len(fields) > 0 {
			caps[fields[0]] = fields[1:]
			listed = append(listed, entry)
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.caps = caps
	s.got(shorten(s.mask(strings.Join(listed, ", ")), 300))
	return nil
}

// presence is what a server says about one article.
type presence int8

const (
	unasked presence = iota // the server gave no answer about the article
	there
	absent
)

// missing says a status code means "no such article". 430 is the standard's answer to a
// Message-ID and 423 to a number (RFC 3977 section 6.2); servers that removed an article
// on request answer 451, and Usenet clients read it the same way.
func missing(code int) bool { return code == 430 || code == 423 || code == 451 }

// stat asks which of the articles the server has, without fetching anything (RFC 3977
// section 6.2.4). The questions travel in pipelines (section 3.5).
func (s *session) stat(ids []string) ([]presence, error) {
	found := make([]presence, len(ids))
	for start := 0; start < len(ids); {
		if err := s.ready(); err != nil {
			return nil, err
		}
		var batch strings.Builder
		end := start
		for end < len(ids) && end-start < pipelineCount && (end == start || batch.Len()+len(ids[end])+9 <= pipelineBytes) {
			batch.WriteString("STAT <" + ids[end] + ">\r\n")
			end++
		}
		if err := s.arm(replyPatience); err != nil {
			return nil, err
		}
		if err := s.write(batch.String()); err != nil {
			return nil, err
		}
		var refusal error
		for i := start; i < end; i++ {
			r, err := s.status()
			switch {
			case err != nil:
				return nil, err
			case r.code == 223:
				found[i] = there
			case missing(r.code):
				found[i] = absent
			case refusal == nil:
				s.got(r.text)
				refusal = s.refused(r, "STAT")
			}
		}
		if refusal != nil {
			return nil, refusal
		}
		start = end
	}
	return found, nil
}

// head fetches the header of one article (RFC 3977 section 6.2.2): field names in lower
// case, the first field of each name, unfolded (section 3.6).
func (s *session) head(id string) (fields map[string][]byte, found bool, err error) {
	r, err := s.ask(blockPatience, "HEAD <"+id+">")
	switch {
	case err != nil:
		return nil, false, err
	case missing(r.code):
		return nil, false, nil
	case r.code != 221:
		return nil, false, s.refused(r, "HEAD")
	}
	fields = map[string][]byte{}
	name := ""
	err = s.block(headLimit, func(line []byte) error {
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			if name != "" {
				fields[name] = append(append(fields[name], ' '), bytes.TrimSpace(line)...)
			}
			return nil
		}
		key, value, isField := bytes.Cut(line, []byte(":"))
		if name = strings.ToLower(string(bytes.TrimSpace(key))); !isField || name == "" || fields[name] != nil {
			name = "" // not a field, or a repeated one: its continuation lines are skipped too
			return nil
		}
		fields[name] = append([]byte{}, bytes.TrimSpace(value)...)
		return nil
	})
	return fields, err == nil, err
}

// body fetches the body of one article of at most limit bytes (RFC 3977 section 6.2.3),
// its lines joined by line feeds. A longer body gives errTooLarge and ends the conversation.
func (s *session) body(id string, limit int) (data []byte, found bool, err error) {
	r, err := s.ask(blockPatience, "BODY <"+id+">")
	switch {
	case err != nil:
		return nil, false, err
	case missing(r.code):
		return nil, false, nil
	case r.code != 222:
		return nil, false, s.refused(r, "BODY")
	}
	err = s.block(limit, func(line []byte) error {
		data = append(append(data, line...), '\n')
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	s.got(fmt.Sprintf("(%d bytes)", len(data)))
	return data, true, nil
}

// group selects a newsgroup and returns its lowest and highest article number (RFC 3977
// section 6.1.1).
func (s *session) group(name string) (low, high int64, carried bool, err error) {
	r, err := s.ask(replyPatience, "GROUP "+name)
	switch {
	case err != nil:
		return 0, 0, false, err
	case r.code == 411:
		return 0, 0, false, nil
	case r.code != 211 || len(r.args) < 3:
		return 0, 0, false, s.refused(r, "GROUP")
	}
	low, lowErr := strconv.ParseInt(r.args[1], 10, 64)
	high, highErr := strconv.ParseInt(r.args[2], 10, 64)
	if lowErr != nil || highErr != nil || low < 0 || high < 0 {
		return 0, 0, false, s.refused(r, "GROUP")
	}
	return low, high, true, nil
}

// over lists the headers of the articles numbered from first to last in the selected group
// (RFC 3977 section 8.3) and hands every line to each.
func (s *session) over(first, last int64, each func(line []byte) error) error {
	command := "OVER"
	if s.xover {
		command = "XOVER"
	}
	span := fmt.Sprintf(" %d-%d", first, last)
	r, err := s.ask(blockPatience, command+span)
	if err == nil && r.code == 500 && !s.xover {
		s.xover = true
		r, err = s.ask(blockPatience, "XOVER"+span)
	}
	switch {
	case err != nil:
		return err
	case r.code == 423 || r.code == 420: // no article in that range
		return nil
	case r.code != 224:
		return s.refused(r, "a list of headers")
	}
	return s.block(overLimit, each)
}

// numbered asks for the Message-ID of the article with a number in the selected group
// (RFC 3977 section 6.2.4, second form).
func (s *session) numbered(number int64) (id string, found bool, err error) {
	r, err := s.ask(replyPatience, "STAT "+strconv.FormatInt(number, 10))
	switch {
	case err != nil:
		return "", false, err
	case missing(r.code):
		return "", false, nil
	case r.code != 223 || len(r.args) < 2:
		return "", false, s.refused(r, "STAT")
	}
	if id, found = messageID(r.args[1]); !found {
		return "", false, s.refused(r, "STAT")
	}
	return id, true, nil
}

// quit says goodbye and hangs up. A conversation that is lost is only hung up.
func (s *session) quit() {
	if !s.lost && s.root.Err() == nil {
		s.until = time.Time{} // goodbye is said also when a stage ran out of time
		// The answer adds nothing: the server hangs up either way.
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
	if s.release != nil {
		s.release()
		s.release = nil
	}
}

// ask sends one command and returns the first line of its answer.
func (s *session) ask(patience time.Duration, command string) (reply, error) {
	if err := s.ready(); err != nil {
		return reply{}, err
	}
	if strings.ContainsAny(command, "\r\n\x00") {
		return reply{}, fmt.Errorf("strata will not send %s a command with a line break in it", s.srv.host)
	}
	if err := s.arm(patience); err != nil {
		return reply{}, err
	}
	s.sent(command)
	if err := s.write(command + "\r\n"); err != nil {
		return reply{}, err
	}
	r, err := s.status()
	if err != nil {
		return reply{}, err
	}
	s.got(r.text)
	return r, nil
}

// ready says whether another command may be sent. When it may not, nothing was sent and
// the conversation stays in step.
func (s *session) ready() error {
	switch {
	case s.lost:
		return fmt.Errorf("%w: the conversation with %s is over", sdk.ErrUnreachable, s.srv.host)
	case s.root.Err() != nil:
		return fmt.Errorf("asking %s was cut short: %w", s.srv.host, context.Cause(s.root))
	case s.overdue():
		return fmt.Errorf("there was no time left to ask %s: %w", s.srv.host, context.DeadlineExceeded)
	}
	return nil
}

// overdue says the time of the present stage of work is over.
func (s *session) overdue() bool { return !s.until.IsZero() && !s.host.Now().Before(s.until) }

// arm sets the deadline of the next exchange: patience from now on the host's clock, or
// the end of the present stage of work if that comes first.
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

func (s *session) write(text string) error {
	if _, err := io.WriteString(s.conn, text); err != nil {
		return s.broke(err)
	}
	return nil
}

// line reads one line without its line ending. The slice is valid until the next read.
func (s *session) line() ([]byte, error) {
	line, err := s.r.ReadSlice('\n')
	if err != nil {
		return nil, s.broke(err)
	}
	return bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r")), nil
}

// status reads the first line of an answer: three digits, then words (RFC 3977 section 3.2).
func (s *session) status() (reply, error) {
	line, err := s.line()
	if err != nil {
		return reply{}, err
	}
	digit := func(c byte) bool { return '0' <= c && c <= '9' }
	if len(line) < 3 || !digit(line[0]) || !digit(line[1]) || !digit(line[2]) || (len(line) > 3 && line[3] != ' ') {
		s.lost = true
		return reply{}, fmt.Errorf("%s does not answer like a news server", s.srv.host)
	}
	text := headerText(line)
	return reply{
		code: int(line[0]-'0')*100 + int(line[1]-'0')*10 + int(line[2]-'0'),
		args: strings.Fields(text[3:]),
		text: shorten(s.mask(text), 200), // masked first: cut short, half a name would stay
	}, nil
}

// block reads a multi-line answer (RFC 3977 section 3.1.1), undoes its dot-stuffing and
// hands every line to each. The rest of an answer cannot be skipped without reading it, so
// one that is longer than limit, or that each rejects, ends the conversation.
func (s *session) block(limit int, each func(line []byte) error) error {
	read := 0
	for {
		line, err := s.line()
		if err != nil {
			return err
		}
		if len(line) == 1 && line[0] == '.' {
			return nil
		}
		if len(line) > 0 && line[0] == '.' {
			line = line[1:]
		}
		if read += len(line) + 2; read > limit {
			s.lost = true
			return fmt.Errorf("%w: %s sent more than %d bytes", errTooLarge, s.srv.host, limit)
		}
		if err := each(line); err != nil {
			s.lost = true
			return err
		}
	}
}

// broke turns a failure of the connection into what happened, for people.
func (s *session) broke(err error) error {
	s.lost = true
	var timeout interface{ Timeout() bool }
	switch {
	case s.root.Err() != nil:
		return fmt.Errorf("asking %s was cut short: %w", s.srv.host, context.Cause(s.root))
	case errors.Is(err, bufio.ErrBufferFull):
		return fmt.Errorf("%s sent a line longer than strata reads", s.srv.host)
	case errors.As(err, &timeout) && timeout.Timeout() && s.overdue() && !s.opening:
		// The stage of work ended while an answer was on its way: strata did not wait
		// longer, which says nothing about the server. Not so the opening, whose time is
		// the server's own patience: one that says nothing through all of it has stopped
		// answering, though the read ran out at the very moment the stage ended.
		return fmt.Errorf("there was no time left to hear %s out: %w", s.srv.host, context.DeadlineExceeded)
	case errors.As(err, &timeout) && timeout.Timeout():
		return fmt.Errorf("%w: %s stopped answering", sdk.ErrUnreachable, s.srv.host)
	default:
		return fmt.Errorf("%w: %s ended the connection", sdk.ErrUnreachable, s.srv.host)
	}
}

// refused turns an answer that is not the expected one into an error with its class.
func (s *session) refused(r reply, command string) error {
	switch {
	case r.code == 480:
		return fmt.Errorf("%w: %s wants a login first; fill in user name and password", sdk.ErrAuth, s.srv.host)
	case r.code == 483:
		return fmt.Errorf("%w: %s wants an encrypted connection; switch Encrypted on", sdk.ErrNotReady, s.srv.host)
	case r.code == 400: // the server is about to hang up (RFC 3977 section 3.2.1)
		s.lost = true
		return sdk.Busy(0, "%s ended the conversation (%s)", s.srv.host, r.text)
	case tooMany(r.text):
		return sdk.Busy(0, "%s allows your account no more connections right now (%s)", s.srv.host, r.text)
	default:
		return fmt.Errorf("%s answered %q to %s", s.srv.host, r.text, command)
	}
}

// tooMany recognises the words with which providers turn a connection away once an
// account has too many open. They use several codes for it (400, 481, 482, 502), so
// only the text tells this from a refused login.
func tooMany(text string) bool {
	text = strings.ToLower(text)
	return strings.Contains(text, "too many") || strings.Contains(text, "connection limit") || strings.Contains(text, "max connection")
}

// sent and got trace one step of the conversation. Nothing reaches the trace or an error
// but through mask, so the two commands of a login show as AUTHINFO USER *** and
// AUTHINFO PASS ***.
func (s *session) sent(text string) { s.out.Trace("> " + s.srv.name + ": " + s.mask(text)) }
func (s *session) got(text string)  { s.out.Trace("< " + s.srv.name + ": " + s.mask(text)) }

// mask removes the account's name and its password from text that is shown to people,
// wherever they stand: a server may repeat either in an answer. The name is how a
// provider knows its customer, and often an e-mail address; a trace gets passed on.
func (s *session) mask(text string) string {
	first, second := s.srv.password, s.srv.user
	if len(second) > len(first) {
		first, second = second, first // the longer one first: it may hold the other
	}
	for _, hidden := range []string{first, second} {
		if hidden != "" {
			text = strings.ReplaceAll(text, hidden, "***")
		}
	}
	return text
}

func contains(list []string, item string) bool {
	for _, entry := range list {
		if entry == item {
			return true
		}
	}
	return false
}
