package ed2k

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// What strata says of itself when it logs in (section 6.2.1, and what clients of today
// send). Every value is either what the protocol needs or true.
const (
	// nick is the name of the user: the fixed word, nothing of the person.
	nick = "strata"
	// port is the TCP port other clients could reach strata on. strata listens nowhere,
	// and says so with 0: servers then hand out a low id without trying to connect to the
	// user's address ("Your 0 port is not reachable").
	port = 0
	// protocolVersion is the version of the eDonkey protocol spoken, which every client
	// of the eMule era states as 0x3C. It is the protocol's number, not a program's.
	protocolVersion = 0x3C
	// capabilities are the promises of the login, each one kept: strata unpacks packed
	// frames (0x001), reads tags in their short form (0x008), reads and sends text as
	// UTF-8 (0x010) and reads sizes of 4 GiB and more (0x100). It claims neither
	// obfuscation nor an auxiliary port.
	capabilities = 0x001 | 0x008 | 0x010 | 0x100
	// software answers the question "which client program, which version" (the tag eMule
	// calls its version: the program's number in the highest byte, its version below).
	// Most servers hang up on a client without this tag ("Your edonkey client is too
	// old"). 0xFF is the number for a compatible client that is none of the known
	// ones, and the version is 0: strata names no program and no
	// version, least of all another program's.
	software = 0xFF << 24
)

// The tags of a login.
const (
	clientName     = 0x01
	clientVersion  = 0x11
	clientFlags    = 0x20
	clientSoftware = 0xFB
)

const (
	// patience bounds one session, from the login to the last answer. A server may take its
	// time over the login: some send the id ten seconds after it was asked, most within a
	// tenth of a second. The core gives a whole call 45 seconds.
	patience = 30 * time.Second
	// identPatience is how long a logged-in server has to say who it is. Silence then is
	// no failure.
	identPatience = 5 * time.Second
	// maxSaid is how many lines of a server's messages are shown or quoted.
	maxSaid = 8
)

// session is one conversation with one server: it logs in, asks, and is closed, all inside
// one call. Nothing of it outlives the call, the user hash least of all.
type session struct {
	net  *network
	out  sdk.Sink
	addr string
	conn sdk.Conn
	in   io.Reader // conn, under the bound on a whole session

	// loud makes every line the server says for people a line of the trace (Check).
	loud bool
	// said holds the first lines the server said since strata last sent something: the
	// words of a refusal.
	said []string
	// shown and hidden count the lines a loud session traced and those it left out.
	shown, hidden int
	// What the server told about itself along the way.
	users, files  uint32
	counted       bool
	name, comment string
	named         bool
}

// login opens a session: it connects, logs in and waits for the id the server hands out.
//
// Every session begins here, so here a server that asked to be left alone is left alone:
// it is not connected to before its time (quiet.go).
func (n *network) login(ctx context.Context, out sdk.Sink, srv server, loud bool) (*session, error) {
	if wait := n.resting(out, srv.addr); wait > 0 {
		sdk.Tracef(out, "%s is not asked: it wanted to be left alone, for another %s.", srv.addr, wait)
		return nil, sdk.Busy(wait, "%s asked to be left alone for another %s", srv.addr, wait)
	}
	sdk.Tracef(out, "> %s: log in as %q, as a client that cannot be reached", srv.addr, nick)
	conn, err := n.host.Dial(ctx, srv.addr, sdk.Security{Mode: sdk.Plain})
	if err != nil {
		sdk.Tracef(out, "< %s: no connection (%v)", srv.addr, err)
		return nil, err // the host says whom it could not reach and why
	}
	s := &session{net: n, out: out, addr: srv.addr, conn: conn, in: &budget{r: conn, left: maxSession}, loud: loud}
	if err := s.enter(); err != nil {
		conn.Close()
		return nil, err
	}
	return s, nil
}

// enter sends the login and reads until the server hands out an id or turns strata away.
func (s *session) enter() error {
	if err := s.conn.SetDeadline(s.net.host.Now().Add(patience)); err != nil {
		return s.lost(err, "before the login")
	}
	// The user hash: 16 bytes nobody can predict, new at every login and sent as drawn, so
	// that no server links two questions by it. It is never shown, kept or reported.
	login := make([]byte, 16, 64)
	s.net.host.Random(login)
	login = binary.LittleEndian.AppendUint32(login, 0) // the client id: none yet
	login = binary.LittleEndian.AppendUint16(login, port)
	login = binary.LittleEndian.AppendUint32(login, 4) // tags
	login = append(login, textTag(clientName, nick)...)
	login = append(login, numberTag(clientVersion, protocolVersion)...)
	login = append(login, numberTag(clientFlags, capabilities)...)
	login = append(login, numberTag(clientSoftware, software)...)
	if err := s.send(opLogin, login); err != nil {
		return s.lost(err, "before the login")
	}
	for {
		p, err := s.next()
		if err != nil {
			return s.refused(err)
		}
		if p.op != opIDChange {
			continue
		}
		r := reader{b: p.body}
		id := r.u32() // what follows it (flags, ports, the user's own address) is not read
		switch {
		case r.short:
			return fmt.Errorf("%s answered the login with %w", s.addr, errUnreadable)
		case id == 0:
			sdk.Tracef(s.out, "< %s: the login is refused: it hands out no id", s.addr)
			return fmt.Errorf("%w: %s gave strata no id%s", sdk.ErrAuth, s.addr, s.quote())
		case id < 1<<24:
			sdk.Tracef(s.out, "< %s: logged in, with a low id: the id of a client the server cannot reach", s.addr)
		default:
			sdk.Tracef(s.out, "< %s: logged in, with a high id: the id of a client the server can reach", s.addr)
		}
		return nil
	}
}

// refused says why a login ended without an id. A server that turns a client away says so
// in a message and hangs up; its words are the failure.
func (s *session) refused(err error) error {
	if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return s.lost(err, "during the login")
	}
	if blacklisted(s.said) {
		sdk.Tracef(s.out, "< %s: the login is refused: it hangs up, and says strata asked too often", s.addr)
		s.rest()
		return sdk.Busy(blackRest, "%s turned strata away%s: it is left alone for %s", s.addr, s.quote(), blackRest)
	}
	if len(s.said) > 0 {
		sdk.Tracef(s.out, "< %s: the login is refused: it hangs up", s.addr)
		return fmt.Errorf("%w: %s turned strata away%s", sdk.ErrAuth, s.addr, s.quote())
	}
	sdk.Tracef(s.out, "< %s: it hangs up without a word", s.addr)
	return fmt.Errorf("%w: %s hung up without answering the login; a server that takes only obfuscated "+
		"connections does that, and strata does not obfuscate", sdk.ErrUnreachable, s.addr)
}

// search sends words as a search expression of one term (section 6.2.9: a server splits the
// term into words that must all match) and returns the files of the answer. It asks for one
// answer: a server that has more says so, and is not asked for it.
func (s *session) search(words string) (entries []entry, more bool, err error) {
	term := []byte{0x01, 0, 0} // a text term, its length
	binary.LittleEndian.PutUint16(term[1:], uint16(len(words)))
	if err := s.send(opSearch, append(term, words...)); err != nil {
		return nil, false, s.lost(err, "before the question")
	}
	for {
		p, err := s.next()
		if err != nil {
			return nil, false, s.lost(err, "after the question")
		}
		switch p.op {
		case opSearchResult:
			entries, more, err := parseResults(p.body)
			if err != nil {
				sdk.Tracef(s.out, "< %s: a search answer that cannot be read", s.addr)
				return nil, false, fmt.Errorf("%s sent %w to the search", s.addr, err)
			}
			return entries, more, nil
		case opReject:
			sdk.Tracef(s.out, "< %s: it rejects the question", s.addr)
			return nil, false, fmt.Errorf("%s rejected the question%s", s.addr, s.quote())
		}
	}
}

// identify asks a logged-in server who it is and traces the answer. eD2k has no question
// for that alone: a server sends its name and description behind its list of other servers,
// or alone where it gives no list out, so the list is asked for and passed over
// unread. strata never contacts a server another server names.
func (s *session) identify() {
	sdk.Tracef(s.out, "> %s: ask who it is", s.addr)
	asked := s.conn.SetDeadline(s.net.host.Now().Add(identPatience)) == nil && s.send(opGetServers, nil) == nil
	for asked && !s.named {
		if _, err := s.next(); err != nil {
			break // it says no more: the login stands
		}
	}
	var about []string
	if s.name != "" {
		about = append(about, "it calls itself "+strconv.Quote(s.name))
	}
	if s.comment != "" {
		about = append(about, "describes itself as "+strconv.Quote(s.comment))
	}
	if s.counted {
		about = append(about, fmt.Sprintf("counts %d users and %d files", s.users, s.files))
	}
	if len(about) == 0 {
		about = []string{"it does not say who it is"}
	}
	sdk.Tracef(s.out, "< %s: %s", s.addr, strings.Join(about, ", "))
	if s.hidden > 0 {
		sdk.Tracef(s.out, "< %s: (%d more lines of its messages are not shown)", s.addr, s.hidden)
	}
}

// send writes one frame. What the server said before belongs to an earlier step.
func (s *session) send(op byte, body []byte) error {
	s.said = nil
	_, err := s.conn.Write(frame(op, body))
	return err
}

// next reads one packet and notes what a server says about itself in passing: messages
// for people, its counts, its name. Everything else is the caller's to use or to drop:
// server lists (strata contacts no address a server names), requests to call another
// client back (strata contacts no client) and opcodes it does not know.
func (s *session) next() (packet, error) {
	p, err := readPacket(s.in)
	if err != nil {
		return packet{}, err
	}
	switch p.op {
	case opMessage:
		for _, line := range parseMessage(p.body) {
			if len(s.said) < maxSaid {
				s.said = append(s.said, line)
			}
			switch {
			case !s.loud:
			case s.shown < maxSaid:
				s.shown++
				sdk.Tracef(s.out, "< %s: it says %s", s.addr, strconv.Quote(line))
			default:
				s.hidden++
			}
		}
	case opStatus:
		r := reader{b: p.body}
		if users, files := r.u32(), r.u32(); !r.short {
			s.users, s.files, s.counted = users, files, true
		}
	case opIdent:
		if name, comment, ok := parseIdent(p.body); ok {
			s.name, s.comment, s.named = name, comment, true
		}
	}
	return p, nil
}

// quote returns the server's own words since strata last spoke, to end a failure with: the
// lines it marked as errors if there are any, otherwise the first few it said.
func (s *session) quote() string {
	lines := s.said
	var marked []string
	for _, line := range lines {
		if strings.HasPrefix(strings.ToUpper(line), "ERROR") {
			marked = append(marked, line)
		}
	}
	if len(marked) > 0 {
		lines = marked
	}
	if len(lines) == 0 {
		return ""
	}
	lines = lines[:min(len(lines), 3)]
	quoted := make([]string, len(lines))
	for i, line := range lines {
		quoted[i] = strconv.Quote(line)
	}
	return "; it says " + strings.Join(quoted, " and ")
}

// lost turns a read or write that failed into the failure of the server. when says at
// which point of the conversation, for people.
func (s *session) lost(err error, when string) error {
	switch {
	case errors.Is(err, errNotED2K):
		sdk.Tracef(s.out, "< %s: something that is no eD2k packet", s.addr)
		return fmt.Errorf("%w: %s answered with something that is no eD2k packet (%v); is it an eD2k server, "+
			"and one that takes connections without obfuscation?", sdk.ErrNotReady, s.addr, err)
	case errors.Is(err, errTooMuch), errors.Is(err, errUnreadable):
		sdk.Tracef(s.out, "< %s: %v", s.addr, err)
		return fmt.Errorf("%s sent %w", s.addr, err)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		sdk.Tracef(s.out, "< %s: it hangs up %s", s.addr, when)
		return fmt.Errorf("%w: %s hung up %s%s", sdk.ErrUnreachable, s.addr, when, s.quote())
	}
	// The deadline passed or the connection broke: either way the server stopped answering.
	// The cause goes to the trace: its wording is the host's, and a plugin run as a file
	// cannot tell one cause from another.
	sdk.Tracef(s.out, "< %s: no answer (%v)", s.addr, err)
	return fmt.Errorf("%w: %s stopped answering %s", sdk.ErrUnreachable, s.addr, when)
}

func (s *session) close() { s.conn.Close() }
