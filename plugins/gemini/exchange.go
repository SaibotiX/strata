package gemini

// One Gemini conversation: connect, know the server by its certificate, send one address,
// read the status line and, of a capsule's answer, the page. Every request of the plugin
// passes request, so that is where a server's wish for quiet and the time a question has
// are kept to.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// linePatience is how long a server has for its status line once the request is sent,
	// and pagePatience for a status line and a page of results together, both generous
	// bounds. Connecting has no connection yet to set a deadline on: the Host gives up on
	// the attempt after ten seconds, and on the handshake after ten more.
	linePatience = 8 * time.Second
	pagePatience = 20 * time.Second
	// lastStart is how far into a question a request may still begin. With the Host's two
	// bounds and linePatience a request that begins then is over 43 seconds in, inside the
	// 45 a question has (sdk.DefaultPatience).
	lastStart = 15 * time.Second
	// maxRedirects is how many redirects are followed: "Client MUST limit the number of
	// redirections they follow to 5" (protocol specification, "Redirection").
	maxRedirects = 5
)

// call is one Search, Locate or Check: what every request of it shares.
type call struct {
	n     *network
	ctx   context.Context
	out   sdk.Sink
	began time.Time // on the host's clock
	// rows holds the hosts of the capsule rows that are on. Only such a host is asked on
	// another port than 1965: the manifest's Reach lets the plugin reach nobody else there.
	rows map[string]bool

	mu     sync.Mutex
	looks  map[string]*looked // the addresses asked about in this call, by their spelling
	spoken map[string]bool    // the rows about one of whose copies a holder answered
}

func (n *network) begin(ctx context.Context, out sdk.Sink, capsules []capsule) *call {
	c := &call{n: n, ctx: ctx, out: out, began: n.host.Now(), rows: map[string]bool{}, looks: map[string]*looked{}, spoken: map[string]bool{}}
	for _, row := range capsules {
		c.rows[row.t.host] = true
	}
	return c
}

// errLate is the failure of what a question had no time left for.
var errLate = errors.New("was not asked: the time this question has was used up before its turn came, and it is asked again with the next question")

// request holds one conversation with the server of a and returns its status line, and
// with page the content behind a success. The connection is closed before it returns:
// where no page is wanted, nothing behind the status line is read.
//
// A status 44 is the server's wish for quiet: it is kept, and the error is sdk.Busy. Every
// other status is the caller's to read.
func (c *call) request(a address, page bool) (reply, []byte, error) {
	t := a.t
	if err := c.ctx.Err(); err != nil {
		return reply{}, nil, fmt.Errorf("%s was not asked: %w", t.name(), context.Cause(c.ctx))
	}
	if t.port != defaultPort && !c.rows[t.host] {
		return reply{}, nil, fmt.Errorf("%s is not asked: strata asks Gemini servers on port %d only, and on another port only "+
			"a search capsule you added", t.name(), defaultPort)
	}
	if wait := c.n.resting(c.out, t); wait > 0 {
		sdk.Tracef(c.out, "%s is not asked: it wanted to be left alone, for another %s.", t.name(), wait)
		return reply{}, nil, sdk.Busy(wait, "%s asked to be left alone for another %s", t.name(), wait)
	}
	if c.n.host.Now().Sub(c.began) > lastStart {
		return reply{}, nil, fmt.Errorf("%s %w", t.name(), errLate)
	}
	text, shown := a.String(), a.shown()
	if page {
		shown = clean(text, 300) // the plugin's own request: the words are the user's
	}
	conn, err := c.n.host.Dial(c.ctx, t.addr(), sdk.Security{Mode: sdk.Unverified, ServerName: t.host})
	if err != nil {
		sdk.Tracef(c.out, "< %s: no connection, so %s is not asked for (%v)", t.name(), shown, err)
		return reply{}, nil, err // the host says whom it could not reach and why
	}
	defer conn.Close()
	// The certificate was shown while the connection was made, so its line comes first: the
	// request is traced once it is sent, and a server that is not trusted is sent none.
	if err := c.known(t, conn); err != nil {
		return reply{}, nil, err
	}
	sdk.Tracef(c.out, "> %s: %s", t.name(), shown)
	// stopped ends a conversation that had begun. Whether the deadline passed or the
	// connection broke, the server stopped answering; the cause goes to the trace, in the
	// host's words.
	stopped := func(when string, cause error) (reply, []byte, error) {
		sdk.Tracef(c.out, "< %s: %s (%v)", t.name(), when, cause)
		return reply{}, nil, fmt.Errorf("%w: %s %s", sdk.ErrUnreachable, t.name(), when)
	}
	patience := linePatience
	if page {
		patience = pagePatience
	}
	if err := conn.SetDeadline(c.n.host.Now().Add(patience)); err != nil {
		return stopped("could not be given a deadline", err)
	}
	if _, err := io.WriteString(conn, text+"\r\n"); err != nil {
		return stopped("hung up before the request was sent", err)
	}
	limited := &io.LimitedReader{R: conn, N: maxHeader + maxBody + 1}
	lines := bufio.NewReaderSize(limited, maxHeader)
	line, err := lines.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		sdk.Tracef(c.out, "< %s: a first line longer than the %d bytes strata reads", t.name(), maxHeader)
		return reply{}, nil, fmt.Errorf("%s %w: its first line is longer than the %d bytes strata reads", t.name(), errNoGemini, maxHeader)
	case err != nil && sdk.ReasonOf(err) == sdk.ReasonTimeout:
		return stopped("did not answer in time", err)
	case err != nil:
		return stopped("hung up before it had answered", err)
	}
	r, err := parseHeader(bytes.TrimRight(line, "\r\n"))
	if err != nil {
		sdk.Tracef(c.out, "< %s: %s", t.name(), clean(string(line), 160))
		return reply{}, nil, fmt.Errorf("%s %w", t.name(), err)
	}
	if r.status == statusSlowDown {
		wait := c.n.slowDown(c.out, t, r.meta)
		sdk.Tracef(c.out, "< %s: %s: it is left alone for %s", t.name(), r.said(), wait)
		return reply{}, nil, sdk.Busy(wait, "%s answered %s and is left alone for %s", t.name(), r.said(), wait)
	}
	switch {
	case r.kind() == 3:
		// Where it leads is somebody else's text, and is shown as the next request is.
		sdk.Tracef(c.out, "< %s: %d, it sends strata on to another address", t.name(), r.status)
		return r, nil, nil
	case r.kind() == 2 && !page:
		sdk.Tracef(c.out, "< %s: %s; strata hangs up without reading what follows", t.name(), r.said())
		return r, nil, nil
	case r.kind() != 2:
		sdk.Tracef(c.out, "< %s: %s", t.name(), r.said())
		return r, nil, nil
	}
	body, err := io.ReadAll(lines)
	switch {
	case err != nil:
		// The server was reached and had begun to answer, so the failure is no "could not
		// be reached": it says what happened, and the cause goes to the trace.
		when := fmt.Sprintf("answered %s and broke off after %d bytes", r.said(), len(body))
		if sdk.ReasonOf(err) == sdk.ReasonTimeout {
			when = fmt.Sprintf("answered %s and fell silent after %d bytes", r.said(), len(body))
		}
		sdk.Tracef(c.out, "< %s: %s (%v)", t.name(), when, err)
		return reply{}, nil, fmt.Errorf("%s %s", t.name(), when)
	case len(body) > maxBody:
		sdk.Tracef(c.out, "< %s: %s, and more than the %d KiB strata reads", t.name(), r.said(), maxBody>>10)
		return reply{}, nil, fmt.Errorf("%s answered more than the %d KiB strata reads of a page of results", t.name(), maxBody>>10)
	}
	return r, body, nil
}

// known holds the server at the far end of conn against the certificate it showed before,
// by trust on first use, before anything is sent to it: "the first time a Gemini client
// connects to a server, it accepts whichever certificate it is presented", kept for "the
// server's hostname and port" (protocol specification, "TLS Server certificate
// validation"). The conversation says which certificate was shown, since when it is known
// and when it ends. A server that is not trusted is not asked, and nothing works around
// that.
func (c *call) known(t target, conn sdk.Conn) error {
	shown, _ := conn.Certificate()
	print := shown.Fingerprint
	if len(print) > 16 {
		print = print[:16] + "…"
	}
	ends := "ends " + shown.NotAfter.UTC().Format(time.DateOnly)
	if !shown.NotAfter.After(c.n.host.Now()) {
		ends = "ended " + shown.NotAfter.UTC().Format(time.DateOnly)
	}
	if shown.Vouched {
		ends += ", vouched for by the public authorities"
	}
	since, err := sdk.FirstUse(c.n.host, t.addr(), conn)
	if err != nil {
		sdk.Tracef(c.out, "< %s: certificate SHA-256 %s, %s: not trusted, so nothing is sent", t.name(), print, ends)
		return fmt.Errorf("%s: %w", t.name(), err)
	}
	sdk.Tracef(c.out, "< %s: certificate SHA-256 %s, known since %s, %s", t.name(), print, since.Format("2006-01-02 15:04 UTC"), ends)
	return nil
}

// ask requests a and follows where the server sends strata on, five times at most: each
// new address under the same rules, a new host with its own certificate and its own wish
// for quiet. It returns the answer that is no redirect, and where it came from.
func (c *call) ask(a address, page bool) (reply, []byte, address, error) {
	for hop := 0; ; hop++ {
		r, body, err := c.request(a, page)
		if err != nil || r.kind() != 3 {
			return r, body, a, err
		}
		if hop == maxRedirects {
			return reply{}, nil, a, fmt.Errorf("%s sends strata on once more, after %d redirects, the most that are followed", a.t.name(), maxRedirects)
		}
		next, err := follow(a, r.meta)
		if err != nil {
			return reply{}, nil, a, fmt.Errorf("%s redirects to %v", a.t.name(), err)
		}
		a = next
	}
}
