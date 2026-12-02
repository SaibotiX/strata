package bittorrent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

// Every request of this plugin is a GET to the address of a row. That address can hold a
// secret: a tracker's announce address often carries an account's key in its path or its
// parameters, and an indexer's request carries the API key. So a request has two forms,
// the one that is sent and the one that may be shown, and whatever comes back as an error
// has the secrets taken out before anyone sees it.

// request is one GET to a row.
type request struct {
	row     sdk.Source
	host    string   // host, and port if the address has one: for people, pauses and memos
	target  string   // what is sent
	shown   string   // what a trace may say of it
	secrets []string // texts that must not reach a trace or an error
	limit   int      // the most bytes read of the answer
}

// reply is a row's answer to one request.
type reply struct {
	status int
	header sdk.Header
	body   []byte
}

// maxRefusal is the most read of an answer that is not a 200: enough for the words a
// server gives its refusal, in whatever form.
const maxRefusal = 4 << 10

// get puts one request to a row and traces it. A redirect is the answer and is not
// followed: a row is asked at its own address, and nobody else learns the question or the
// key in it. A row that asked to be left alone is not contacted before the time it named.
func (n *network) get(ctx context.Context, out sdk.Sink, q request) (*reply, error) {
	if wait := n.paused(out, q); wait > 0 {
		sdk.Tracef(out, "%s is not asked: it wanted to be left alone, for another %s.", q.host, wait)
		return nil, sdk.Busy(wait, "%s asked to be left alone for another %s", q.host, wait)
	}
	sdk.Tracef(out, "> GET %s", q.shown)
	res, err := n.host.Fetch(ctx, sdk.Request{URL: q.target, NoRedirect: true})
	if err != nil {
		err = q.hide(err)
		sdk.Tracef(out, "< %s: no answer (%v)", q.host, err)
		return nil, err
	}
	defer res.Body.Close()
	limit := q.limit
	if res.Status != 200 {
		limit = maxRefusal
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	switch {
	case err != nil && res.Status == 200:
		sdk.Tracef(out, "< %s: 200, but the answer broke off", q.host)
		return nil, fmt.Errorf("%w: the answer of %s broke off", sdk.ErrUnreachable, q.host)
	case len(body) > limit && res.Status == 200:
		sdk.Tracef(out, "< %s: 200, but the answer is larger than strata reads", q.host)
		return nil, fmt.Errorf("%s answered more than the %d KiB strata reads of such an answer", q.host, limit>>10)
	}
	return &reply{status: res.Status, header: res.Header, body: body[:min(len(body), limit)]}, nil
}

// hide returns err with the secrets of the request taken out of its text, and the same
// class.
func (q request) hide(err error) error {
	text := err.Error()
	for _, secret := range q.secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "…")
		}
	}
	if text == err.Error() {
		return err
	}
	return &discreet{text: text, err: err}
}

// discreet is an error whose text had a secret removed.
type discreet struct {
	text string
	err  error
}

func (e *discreet) Error() string { return e.text }
func (e *discreet) Unwrap() error { return e.err }

// refusal turns an answer that is not the one asked for into the error to report, and
// notes the pause a busy server asks for. said is what the server said in words, if it
// said anything a person can read.
func (n *network) refusal(out sdk.Sink, q request, r *reply, said string) error {
	what := fmt.Sprintf("%s answered %d", q.host, r.status)
	if why := reasons[r.status]; why != "" {
		what += " (" + why + ")"
	}
	if said != "" {
		what += ": " + strconv.Quote(said)
	}
	switch {
	case r.status == 429 || (r.status == 503 && r.header.Get("Retry-After") != ""):
		wait := retryAfter(r.header, n.host.Now())
		if wait == 0 {
			sdk.Tracef(out, "< %s: %d, it wants to be left alone for a while", q.host, r.status)
			n.rest(out, q, 0)
			return sdk.Busy(0, "%s", what)
		}
		sdk.Tracef(out, "< %s: %d, it wants to be left alone for %s", q.host, r.status, wait)
		n.rest(out, q, wait)
		return sdk.Busy(wait, "%s and wants to be left alone for %s", what, wait)
	case r.status/100 == 3:
		elsewhere := "another address"
		if to, err := url.Parse(r.header.Get("Location")); err == nil && to.Hostname() != "" && utf8.ValidString(to.Hostname()) {
			elsewhere = to.Scheme + "://" + strings.ToLower(to.Host)
		}
		sdk.Tracef(out, "< %s: %d, it sends strata on to %s, where strata does not follow", q.host, r.status, elsewhere)
		return fmt.Errorf("%s does not answer itself but sends strata on to %s: a row is asked at its own address only, "+
			"so give the row the address that answers", q.host, elsewhere)
	}
	sdk.Tracef(out, "< %s: %d", q.host, r.status)
	return errors.New(what)
}

// reasons says in plain words what the HTTP status codes mean that a row may answer when
// it does not do what was asked.
var reasons = map[int]string{
	400: "it did not understand the request",
	401: "it wants a login",
	403: "it refuses access",
	404: "there is nothing at this address",
	405: "it does not take this kind of request",
	410: "there is nothing at this address any more",
	429: "too many requests",
	500: "it broke while answering",
	501: "it does not offer this",
	502: "the server behind it did not answer",
	503: "it is overloaded or being maintained",
	504: "the server behind it took too long",
}

const (
	// shortRest is how long a server is left alone that said "too many requests" without
	// saying for how long.
	shortRest = 15 * time.Minute
	// longestRest bounds what a server can ask for, so that a faulty or hostile answer
	// cannot silence a row for good.
	longestRest = 24 * time.Hour
)

// pauseKey names a row at an address: a row that is given another address is another
// server, which asked for nothing.
func (q request) pauseKey() string { return q.row.ID + " " + q.host }

// rest notes that a row's server asked to be left alone for wait; 0 means it did not say
// how long. The pause is the row's own and is not returned to the core as the network's:
// one busy tracker must not silence the others. It is kept through the plugin's host
// (sdk.Rest) and in no variable: the next call keeps to it, and so does a strata that was
// stopped and started since.
func (n *network) rest(out sdk.Sink, q request, wait time.Duration) {
	if wait <= 0 {
		wait = shortRest
	}
	if err := sdk.Rest(n.host, q.pauseKey(), wait); err != nil {
		sdk.Tracef(out, "strata could not keep the wish of %s for quiet for the next time (%v).", q.host, err)
	}
}

// paused returns how much longer a row's server wants to be left alone, rounded up to
// seconds. A store that cannot be read counts as no wish, and the trace says so.
func (n *network) paused(out sdk.Sink, q request) time.Duration {
	wait, err := sdk.Resting(n.host, q.pauseKey())
	if err != nil {
		sdk.Tracef(out, "What strata kept of the wish of %s for quiet cannot be read (%v): it asks as if for the first time.", q.host, err)
	}
	return wait
}

// retryAfter reads how long a busy server wants to be left alone: Retry-After as seconds
// or as a date (RFC 9110 section 10.2.3). 0 means it did not say.
func retryAfter(h sdk.Header, now time.Time) time.Duration {
	field := strings.TrimSpace(h.Get("Retry-After"))
	var wait time.Duration
	if delta, err := strconv.ParseInt(field, 10, 64); err == nil {
		wait = seconds(delta, longestRest)
	} else if at, err := time.Parse(time.RFC1123, field); err == nil {
		wait = at.Sub(now)
	}
	return min(max(wait, 0), longestRest).Truncate(time.Second)
}

// seconds turns a number of seconds from an answer into a duration of at most most, which
// cannot overflow.
func seconds(n int64, most time.Duration) time.Duration {
	return time.Duration(min(max(n, 0), int64(most/time.Second))) * time.Second
}

// tidy makes text from an answer fit to show: valid UTF-8, on one line, without control
// characters, and no longer than most runes.
func tidy(text string, most int) string {
	text = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case r < 0x20 || (r >= 0x7f && r < 0xa0):
			return -1
		}
		return r
	}, strings.ToValidUTF8(text, "\uFFFD"))
	text = strings.Join(strings.Fields(text), " ")
	if utf8.RuneCountInString(text) > most {
		text = string([]rune(text)[:most]) + "…"
	}
	return text
}
