package gnutella

// One visit to one ultrapeer, as a leaf: connect, shake hands, hand over an empty routing
// table, put the question, gather the hits it routes back, say goodbye. One connection,
// which ends before the call does.
//
// The handshake is three steps in the style of HTTP (Gnutella 0.6 draft, 2.1, and the
// handshaking 0.6 specification): strata's headers, the ultrapeer's status and headers,
// strata's "200 OK". What strata says of itself:
//
//   - "User-Agent: strata/<version>", the plugin's own. Never another program's name:
//     gtk-gnutella checks a known name against what such a program would send, takes a
//     leaf under a false one for "transient" and drops its queries.
//   - "X-Ultrapeer: False": strata comes as a leaf.
//   - "X-Query-Routing: 0.1": it hands over a routing table.
//   - "Accept-Encoding: deflate": a gtk-gnutella that is short of room turns away a leaf
//     that cannot read a deflated stream, with 403 "Compressed connection preferred".
//     An ultrapeer that answers "Content-Encoding: deflate" sends
//     everything behind its headers deflated.
//   - "Bye-Packet: 0.1": only a leaf that says this is told why it is hung up on, and
//     strata says goodbye itself.
//
// And what it does not say: "Vendor-Message", which makes a message a duty: without it
// within 50 messages a leaf is no longer "genuine" and its queries are dropped.
//
// Then nothing is answered. An ultrapeer pings a leaf it has not heard for two minutes
// and hangs up after four unanswered pings: strata is gone long before. It asks for no
// guidance of the search (no bit for it in the query), so no question of status is owed an
// answer.

import (
	"bufio"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// handshakeWait is how long an ultrapeer has for its side of the handshake.
	handshakeWait = 10 * time.Second
	// gatherFor is how long hits are gathered after the question. An ultrapeer asks its
	// own leaves first, then three ultrapeers, and after some seconds one more every few
	// seconds, so hits keep coming for a while.
	gatherFor = 30 * time.Second
	// maxLine and maxHeaders bound the handshake: a line of 4 KiB and 64 lines hold a
	// normal handshake several times over.
	maxLine    = 4096
	maxHeaders = 64
	// maxMessage is the longest message that is read. gtk-gnutella itself hangs up on a
	// hit above 40 KiB and takes no message above 64 KiB.
	maxMessage = 64 << 10
	// maxStream bounds what one ultrapeer may send in one visit, inflated: far above the
	// few hundred kilobytes a search brings, far below what would matter.
	maxStream = 16 << 20
	// maxTried is the most hosts an ultrapeer's refusal is taken to name
	// ("X-Try-Ultrapeers"): gtk-gnutella names ten.
	maxTried = 10
)

// outcome is how a visit ended.
type outcome int

const (
	asked   outcome = iota // the question was put and its hits gathered
	turned                 // the ultrapeer could not be asked: another may be
	resting                // it was not connected to, because it was too lately
)

// visit is one visit of a call.
type visit struct {
	c    *call
	door door
	name string // what the conversation calls the ultrapeer
	conn sdk.Conn
	in   io.Reader
	bye  bool // the ultrapeer reads a goodbye
}

// greeting is an ultrapeer's side of the handshake.
type greeting struct {
	status int
	reason string
	fields map[string]string // lower-case names
}

// turnedAway is a visit that ended before the question: its words are for the error of a
// call that got in nowhere and, for a row, that row's failure.
type turnedAway struct {
	err  error
	more []netip.AddrPort // hosts the ultrapeer named instead of itself
	// wait is for how much longer the ultrapeer is left alone, where it was not connected
	// to at all.
	wait time.Duration
}

// call on a door: connect, ask, gather into found. It returns how it ended, and for a
// visit that did not ask, why.
func (c *call) visit(d door, name, text string, found *gathered) (outcome, *turnedAway) {
	// What the ultrapeer asked for when it turned strata away is its wish, and kept to.
	if wait := c.resting(wished(d.addr)); wait > 0 {
		sdk.Tracef(c.out, "%s is not connected to: it turned strata away before, and is left alone for another %s, the time it named.", name, wait)
		return resting, &turnedAway{wait: wait, err: sdk.Busy(wait, "%s turned strata away before and is left alone for another %s, the time it named", name, wait)}
	}
	// The turn is strata's own pace, and taken before the connection: whatever comes of
	// it, this one counts there, and no call beside this one takes the same turn.
	if wait := c.claim(connected(d.addr), connectRest); wait > 0 {
		sdk.Tracef(c.out, "%s is not connected to: strata connects to one ultrapeer once a minute, since a third connection in a minute is a ban there. It is left alone for another %s.", name, wait)
		return resting, &turnedAway{wait: wait, err: sdk.Paced("%s was connected to a moment ago and is left alone for another %s: strata connects to one ultrapeer once a minute, since a third connection in a minute is a ban there", name, wait)}
	}
	sdk.Tracef(c.out, "> %s: connect, as a leaf", name)
	conn, err := c.n.host.Dial(c.ctx, d.addr, sdk.Security{Mode: sdk.Plain})
	if err != nil {
		sdk.Tracef(c.out, "< %s: no connection", name)
		c.forget(d)
		return turned, &turnedAway{err: fmt.Errorf("%w: %s took no connection", sdk.ErrUnreachable, name)}
	}
	v := &visit{c: c, door: d, name: name, conn: conn}
	defer conn.Close()
	if away := v.shake(); away != nil {
		return turned, away
	}
	c.took(d)
	v.ask(text, found)
	return asked, nil
}

// shake holds the handshake. It returns nil where the ultrapeer took strata as a leaf.
func (v *visit) shake() *turnedAway {
	c := v.c
	hello := "GNUTELLA CONNECT/0.6\r\n" +
		"User-Agent: strata/" + version + "\r\n" +
		"X-Ultrapeer: False\r\n" +
		"X-Query-Routing: 0.1\r\n" +
		"Accept-Encoding: deflate\r\n" +
		"Bye-Packet: 0.1\r\n\r\n"
	if err := v.conn.SetDeadline(c.n.host.Now().Add(handshakeWait)); err != nil {
		return v.broke(err)
	}
	if _, err := v.conn.Write([]byte(hello)); err != nil {
		return v.broke(err)
	}
	reader := bufio.NewReaderSize(v.conn, maxLine)
	g, err := readGreeting(reader)
	if errors.Is(err, errSilent) {
		// A gtk-gnutella says "429 Banned" once and nothing from then on: it takes the
		// connection of a banned address and lets it idle. Nothing tells that from a host
		// that is merely slow, so it is left alone as one that banned.
		c.rest(wished(v.door.addr), banRest)
		sdk.Tracef(c.out, "< %s: it took the connection and said nothing within %s, as an ultrapeer does that banned this address; it is left alone for %s", v.name, handshakeWait, banRest)
		return &turnedAway{err: sdk.Busy(banRest, "%s took the connection and said nothing, as an ultrapeer does that banned this address; it is left alone for %s", v.name, banRest)}
	}
	if err != nil {
		sdk.Tracef(c.out, "< %s: %v", v.name, err)
		c.forget(v.door)
		class := sdk.ErrUnreachable
		if errors.Is(err, errNoGnutella) {
			class = sdk.ErrNotReady
		}
		return &turnedAway{err: fmt.Errorf("%w: %s: %v", class, v.name, err)}
	}
	said := fmt.Sprintf("%d %s", g.status, g.reason)
	if program := g.program(); program != "" {
		said += ", from " + program
	}
	switch {
	case g.closed():
		// A network of its own behind Gnutella's handshake: nobody there answers a stranger.
		c.forget(v.door)
		if v.door.row == nil {
			c.rest(aside(v.door.addr), closedRest)
		}
		sdk.Tracef(c.out, "< %s: %s; it belongs to a closed network that speaks Gnutella's handshake and asks for a password of its own: it is not asked", v.name, said)
		return &turnedAway{err: fmt.Errorf("%w: %s belongs to a closed network that asks for a password of its own (%d %s): nobody there answers strata", sdk.ErrNotReady, v.name, g.status, g.reason), more: nil}
	case g.status == 200 && strings.EqualFold(g.fields["x-ultrapeer"], "true"):
	case g.leaf():
		// It says that it is a leaf itself now. Its pong may say otherwise for as long as
		// it likes: it is forgotten, and whoever is no row is not asked again for a while.
		more := tried(g.fields["x-try-ultrapeers"])
		c.forget(v.door)
		if v.door.row == nil {
			c.rest(aside(v.door.addr), leafRest)
		}
		sdk.Tracef(c.out, "< %s: %s; it is no ultrapeer now, names %s to try instead, and is not asked", v.name, said, count(len(more), "ultrapeer", "ultrapeers"))
		return &turnedAway{err: fmt.Errorf("%w: %s is no ultrapeer now (%d %s): a question by words goes to an ultrapeer", sdk.ErrNotReady, v.name, g.status, g.reason), more: more}
	case g.status == 503:
		// Full, or it wants another kind of leaf: an answer, with whom to try instead.
		more := tried(g.fields["x-try-ultrapeers"])
		wait := cmpOr(spokenTime(g.reason), fullRest)
		c.rest(wished(v.door.addr), wait)
		sdk.Tracef(c.out, "< %s: %s; it names %s to try instead, and is left alone for %s", v.name, said, count(len(more), "ultrapeer", "ultrapeers"), wait)
		return &turnedAway{err: sdk.Busy(wait, "%s has no room for a leaf (%d %s); it is left alone for %s", v.name, g.status, g.reason, wait), more: more}
	case g.status == 429:
		// "Banned for 5m": too many connections from this address.
		wait := cmpOr(spokenTime(g.reason), banRest)
		c.rest(wished(v.door.addr), wait)
		sdk.Tracef(c.out, "< %s: %s; it is left alone for %s", v.name, said, wait)
		return &turnedAway{err: sdk.Busy(wait, "%s turned strata away for coming too often (%d %s); it is left alone for %s", v.name, g.status, g.reason, wait)}
	default:
		sdk.Tracef(c.out, "< %s: %s; it is not asked", v.name, said)
		return &turnedAway{err: fmt.Errorf("%s turned strata away: %d %s", v.name, g.status, g.reason), more: tried(g.fields["x-try-ultrapeers"])}
	}
	deflated := hasToken(g.fields["content-encoding"], "deflate")
	v.bye = g.fields["bye-packet"] != ""
	v.in = reader
	if deflated {
		v.in = &inflating{from: reader}
		said += "; its stream comes deflated"
	}
	v.in = &bounded{from: v.in, left: maxStream}
	sdk.Tracef(c.out, "< %s: %s; it takes strata as a leaf", v.name, said)
	return nil
}

// broke is a handshake that ended because the connection did.
func (v *visit) broke(err error) *turnedAway {
	sdk.Tracef(v.c.out, "< %s: the connection broke off", v.name)
	v.c.forget(v.door)
	return &turnedAway{err: fmt.Errorf("%w: %s: the connection broke off (%s)", sdk.ErrUnreachable, v.name, sdk.ReasonOf(err))}
}

// ask ends the handshake, hands over the empty table, puts the question and gathers.
func (v *visit) ask(text string, found *gathered) {
	c := v.c
	host := c.n.host
	// The ids are drawn in the order they are written: the table's two, then the question's.
	first := append([]byte("GNUTELLA/0.6 200 OK\r\n\r\n"), emptyTable(host)...)
	id := newID(host)
	first = append(first, query(id, text)...)
	if _, err := v.conn.Write(first); err != nil {
		sdk.Tracef(c.out, "< %s: the connection broke off before the question was put", v.name)
		return
	}
	sent := host.Now()
	until := sent.Add(gatherFor)
	if end := c.began.Add(callRoom); end.Before(until) {
		until = end
	}
	sdk.Tracef(c.out, "> %s: an empty routing table, then the question; strata gathers answers for %s", v.name, until.Sub(sent).Round(time.Second))
	if err := v.conn.SetDeadline(until); err != nil {
		return
	}
	messages, others, firstAt, lastAt := 0, 0, time.Duration(0), time.Duration(0)
	programs := map[[idSize]byte]bool{} // who answered through this ultrapeer
	ending := ""
	head := make([]byte, headerSize)
	for ending == "" {
		if _, err := io.ReadFull(v.in, head); err != nil {
			ending = v.ended(err)
			break
		}
		h, ok := readHeader(head)
		if !ok || h.size > maxMessage {
			ending = "it sent a message longer than any message is, and strata hung up"
			break
		}
		payload := make([]byte, h.size)
		if _, err := io.ReadFull(v.in, payload); err != nil {
			ending = v.ended(err)
			break
		}
		switch {
		case h.function == fnHit && h.id == id:
			if messages == 0 {
				firstAt = host.Now().Sub(sent)
			}
			messages++
			lastAt = host.Now().Sub(sent)
			if program, ok := found.add(payload); ok {
				programs[program] = true
			}
		case h.function == fnBye:
			ending = "it hung up: " + farewell(payload)
		default:
			others++ // its own pings, pongs and questions: read past, and not answered
		}
	}
	said := fmt.Sprintf("%s in answer", count(messages, "message", "messages"))
	if messages > 0 {
		said += fmt.Sprintf(" from %s, the first after %s and the last after %s", count(len(programs), "program", "programs"), firstAt.Round(time.Second), lastAt.Round(time.Second))
	}
	if others > 0 {
		said += fmt.Sprintf("; %s of its own read past", count(others, "message", "messages"))
	}
	if ending != "" && ending != timeUp {
		said += "; " + ending
	}
	sdk.Tracef(c.out, "< %s: %s", v.name, said)
	if v.bye && !strings.HasPrefix(ending, "it hung up") {
		// A goodbye is the last thing a program sends before it closes (the Bye message
		// specification, 3). The ultrapeer then ends the search it runs for strata.
		if v.conn.SetDeadline(host.Now().Add(2*time.Second)) == nil {
			if _, err := v.conn.Write(bye(host)); err == nil {
				sdk.Tracef(c.out, "> %s: goodbye", v.name)
			}
		}
	}
}

// timeUp is the ending of a visit whose time to gather is over: the usual one.
const timeUp = "time"

// ended says in words why reading stopped.
func (v *visit) ended(err error) string {
	switch {
	case sdk.ReasonOf(err) == sdk.ReasonTimeout:
		return timeUp
	case errors.Is(err, errTooMuch):
		return "it sent more than strata reads in one visit, and strata hung up"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "it hung up without a word"
	default:
		return "its stream could not be read on"
	}
}

// farewell reads a goodbye: a code and a sentence (the Bye message specification, 2). Only
// the first line of the sentence is shown, with no address in it (spoken): more lines are
// headers, which can name hosts.
func farewell(payload []byte) string {
	if len(payload) < 2 {
		return "without a reason"
	}
	code := binary.LittleEndian.Uint16(payload)
	line, _, _ := strings.Cut(string(payload[2:]), "\r")
	line, _, _ = strings.Cut(line, "\x00")
	return strconv.Itoa(int(code)) + " " + spoken(line, 80)
}

var (
	errNoGnutella = errors.New("it answered with something that is no Gnutella handshake; is it a Gnutella host?")
	errSilent     = errors.New("it did not answer the handshake in time")
)

// readGreeting reads the status line and the headers, each bounded in length and all in
// number.
func readGreeting(r *bufio.Reader) (greeting, error) {
	g := greeting{fields: map[string]string{}}
	line, err := readLine(r)
	if err != nil {
		return g, err
	}
	rest, isGnutella := strings.CutPrefix(line, "GNUTELLA/0.6 ")
	code, reason, _ := strings.Cut(rest, " ")
	status, err := strconv.Atoi(code)
	if !isGnutella || err != nil || status < 100 || status > 999 {
		return g, errNoGnutella
	}
	g.status, g.reason = status, spoken(placeless(reason), 80)
	for lines := 0; ; lines++ {
		if lines == maxHeaders {
			return g, errNoGnutella
		}
		line, err := readLine(r)
		if err != nil {
			return g, err
		}
		if line == "" {
			return g, nil
		}
		name, content, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if _, twice := g.fields[name]; !twice {
			g.fields[name] = strings.TrimSpace(content)
		}
	}
}

// readLine reads one line of the handshake, without its ending.
func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return "", errNoGnutella
	case err != nil && sdk.ReasonOf(err) == sdk.ReasonTimeout:
		return "", errSilent
	case err != nil:
		return "", errors.New("it hung up during the handshake")
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

// leaf says whether a host's answer says that it is a leaf itself, and so nobody a leaf
// can ask. Three answers say so:
//
//   - 200 without "X-Ultrapeer: True": it takes the connection as a peer of old.
//   - 204: gtk-gnutella as a leaf answers whoever is no ultrapeer "204 Shielded leaf node".
//   - a refusal that carries "X-Ultrapeer: False", which gtk-gnutella writes into every
//     5xx it sends while it is a leaf, or whose words say "leaf mode", as in "503 In Leaf
//     Mode", which a host can answer even when its pong said it was an ultrapeer with room.
//
// "503 Not Good Leaf" is none of these: there the ultrapeer finds the asker no good leaf.
func (g greeting) leaf() bool {
	switch {
	case g.status == 200:
		return !strings.EqualFold(g.fields["x-ultrapeer"], "true")
	case g.status == 204:
		return true
	case g.status < 300:
		return false
	}
	reason := strings.ToLower(g.reason)
	return strings.EqualFold(g.fields["x-ultrapeer"], "false") || strings.Contains(reason, "leaf mode") || strings.Contains(reason, "shielded")
}

// closed says whether a host's answer shows a closed network: one that speaks Gnutella's
// handshake and lets in only programs that answer a challenge of its own. gtk-gnutella
// declines such a host by two signs: a challenge in its headers, and the name Foxy,
// whose network that is. Such a host takes strata as a
// leaf, answers nothing and hangs up.
func (g greeting) closed() bool {
	_, challenge := g.fields["x-auth-challenge"]
	_, fpChallenge := g.fields["fp-auth-challenge"]
	return challenge || fpChallenge || strings.HasPrefix(g.fields["user-agent"], "Foxy ")
}

// program is the name of the ultrapeer's program, for the conversation: the first word of
// its "User-Agent", which is a program's name and version and nothing of a person.
func (g greeting) program() string {
	word, _, _ := strings.Cut(clean(g.fields["user-agent"], maxLine), " ")
	return spoken(word, 40)
}

// tried reads the hosts an ultrapeer names to try instead of itself: addresses with
// ports, separated by commas (Gnutella 0.6 draft, 2.1: "X-Try: 1.2.3.4:1234,3.4.5.6:3456").
func tried(field string) []netip.AddrPort {
	var list []netip.AddrPort
	for _, word := range strings.Split(field, ",") {
		addr, err := netip.ParseAddrPort(strings.TrimSpace(word))
		if err == nil && addr.Port() != 0 && addr.Addr().Is4() && len(list) < maxTried {
			list = append(list, addr)
		}
	}
	return list
}

// hasToken says whether a header names a word among its comma-separated words.
func hasToken(field, token string) bool {
	for _, word := range strings.Split(field, ",") {
		if strings.EqualFold(strings.TrimSpace(word), token) {
			return true
		}
	}
	return false
}

// cmpOr returns the first time that is one.
func cmpOr(a, b time.Duration) time.Duration {
	if a > 0 {
		return a
	}
	return b
}

// inflating reads a deflated stream. The reader is made at the first read and not
// before: making it reads the stream's first bytes, which come when the ultrapeer first
// has something to say.
type inflating struct {
	from io.Reader
	z    io.Reader
}

func (i *inflating) Read(p []byte) (int, error) {
	if i.z == nil {
		z, err := zlib.NewReader(i.from)
		if err != nil {
			return 0, err
		}
		i.z = z
	}
	return i.z.Read(p)
}

// bounded reads at most so many bytes of a stream and then fails: what an ultrapeer may
// send in one visit has an end, however far it inflates.
type bounded struct {
	from io.Reader
	left int
}

var errTooMuch = errors.New("more than one visit reads")

func (b *bounded) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errTooMuch
	}
	n, err := b.from.Read(p[:min(len(p), b.left)])
	b.left -= n
	return n, err
}
