package ipfs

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

// endpoint is the address of a row, as the user typed it and as it may be shown.
type endpoint struct {
	base  *url.URL // without a trailing slash; may carry a login or a key of the user's
	shown string   // scheme, host and path only: what a trace or an error may say
	host  string   // host name, and port if one was typed: for people and for pauses
	// login says the user typed a login or parameters into the address: the only place
	// a row has for a key.
	login bool
}

// parseEndpoint reads the address of a row. A bare host name means https.
func parseEndpoint(typed string) (endpoint, error) {
	typed = strings.TrimSpace(typed)
	if typed == "" {
		return endpoint{}, fmt.Errorf("%w: the row has no address", sdk.ErrNotReady)
	}
	if !strings.Contains(typed, "://") {
		typed = "https://" + typed
	}
	u, err := url.Parse(typed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || !utf8.ValidString(u.Host) {
		return endpoint{}, fmt.Errorf("%w: the address of the row is not a web address (https://…)", sdk.ErrNotReady)
	}
	u.Path, u.RawPath, u.Fragment, u.RawFragment = strings.TrimRight(u.Path, "/"), "", "", ""
	return endpoint{base: u, host: strings.ToLower(u.Host), login: u.User != nil || u.RawQuery != ""}.described(), nil
}

// described fills in what may be shown of the address as it is now.
func (e endpoint) described() endpoint {
	e.shown = (&url.URL{Scheme: e.base.Scheme, Host: e.base.Host, Path: e.base.Path}).String()
	return e
}

// byNumber returns the address of a row that names this computer "localhost", written with
// the number 127.0.0.1 instead and as it may be shown; "" for every other row. Below the
// name localhost an IPFS node gives each content id a host name of its own and sends every
// question on to it. A number has no names below it, so there the node answers itself.
func (e endpoint) byNumber() string {
	if !strings.EqualFold(e.base.Hostname(), "localhost") {
		return ""
	}
	host := "127.0.0.1"
	if port := e.base.Port(); port != "" {
		host += ":" + port
	}
	return (&url.URL{Scheme: e.base.Scheme, Host: host, Path: e.base.Path}).String()
}

// under returns the address of something below the row's address, to request and to show.
// Parameters the user typed stay in the request and out of what is shown.
func (e endpoint) under(path string, parameters url.Values) (target, shown string) {
	u := *e.base
	u.Path += path
	query := u.Query()
	for key, values := range parameters {
		query[key] = values
	}
	u.RawQuery = query.Encode()
	shown = e.shown + path
	if len(parameters) > 0 {
		shown += "?" + parameters.Encode()
	}
	return u.String(), shown
}

// reply is a row's answer to one request.
type reply struct {
	status int
	header sdk.Header
	body   []byte // read only from a 200 to a GET
}

// maxAnswer is the most of one answer that is read. A router lists at most 100 providers
// in an answer, a few hundred bytes each; anything larger is a mistake or an attack.
const maxAnswer = 2 << 20

// send puts one request to a row and traces it. A redirect is the answer and is not
// followed: a row is asked at its own address and nobody else learns the question. A host
// that asked to be left alone is not contacted before the time it named.
func (n *network) send(ctx context.Context, out sdk.Sink, e endpoint, method, target, shown string, header map[string]string) (*reply, error) {
	if wait := n.paused(out, e.host); wait > 0 {
		sdk.Tracef(out, "%s is not asked: it wanted to be left alone, for another %s.", e.host, wait)
		return nil, sdk.Busy(wait, "%s asked to be left alone for another %s", e.host, wait)
	}
	sdk.Tracef(out, "> %s %s", method, shown)
	res, err := n.host.Fetch(ctx, sdk.Request{Method: method, URL: target, Header: header, NoRedirect: true})
	if err != nil {
		sdk.Tracef(out, "< %s: no answer (%v)", e.host, err)
		return nil, err
	}
	defer res.Body.Close()
	r := &reply{status: res.Status, header: res.Header}
	if method != "GET" || res.Status != 200 {
		return r, nil
	}
	r.body, err = io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		sdk.Tracef(out, "< %s: 200, but the answer broke off", e.host)
		return nil, fmt.Errorf("the answer of %s broke off: %w", e.host, err)
	}
	if len(r.body) > maxAnswer {
		sdk.Tracef(out, "< %s: 200, but the answer is larger than strata reads", e.host)
		return nil, fmt.Errorf("%s answered more than the %d MiB strata reads", e.host, maxAnswer>>20)
	}
	return r, nil
}

// refusal turns an answer that is neither a yes nor a no into the error to report, and
// notes the pause a busy host asks for.
func (n *network) refusal(out sdk.Sink, e endpoint, r *reply) error {
	said := fmt.Sprintf("%s answered %d", e.host, r.status)
	if why := reasons[r.status]; why != "" {
		said += " (" + why + ")"
	}
	switch {
	case r.status == 429 || (r.status == 503 && r.header.Get("Retry-After") != ""):
		wait := retryAfter(r.header, n.host.Now())
		if wait == 0 {
			sdk.Tracef(out, "< %s: %d, it wants to be left alone for a while", e.host, r.status)
			n.rest(out, e.host, 0)
			return sdk.Busy(0, "%s", said)
		}
		sdk.Tracef(out, "< %s: %d, it wants to be left alone for %s", e.host, r.status, wait)
		n.rest(out, e.host, wait)
		return sdk.Busy(wait, "%s and wants to be left alone for %s", said, wait)
	case r.status/100 == 3:
		elsewhere := "another address"
		if to, err := url.Parse(r.header.Get("Location")); err == nil && to.Hostname() != "" && utf8.ValidString(to.Hostname()) {
			elsewhere = strings.ToLower(to.Hostname())
		}
		sdk.Tracef(out, "< %s: %d, it sends strata on to %s, where strata does not follow", e.host, r.status, elsewhere)
		said := fmt.Sprintf("%s does not answer itself but sends strata on to %s: a row is asked at its own address only", e.host, elsewhere)
		if numbered := e.byNumber(); numbered != "" && strings.HasSuffix(elsewhere, ".localhost") {
			return fmt.Errorf("%s, and a node on this computer answers itself at %s, so give the row that address", said, numbered)
		}
		return fmt.Errorf("%s, so give the row an address that answers itself", said)
	}
	sdk.Tracef(out, "< %s: %d", e.host, r.status)
	switch {
	case r.status == 401 && e.login:
		// The one refusal that is the contract's "the login was refused": the user gave one.
		return fmt.Errorf("%w: %s although the address of the row carries a login or a key: it does not accept that one", sdk.ErrAuth, said)
	case r.status == 401:
		// strata gave no login, so none was refused: a plain failure that says what is wanted.
		return errors.New(said + "; a key it gave you belongs into the address of the row")
	}
	return errors.New(said)
}

// reasons says in plain words what the HTTP status codes mean that a router or a gateway
// may answer when it does not do what was asked.
var reasons = map[int]string{
	400: "it did not understand the request",
	401: "it wants a login",
	403: "it refuses access",
	405: "it does not take this kind of request",
	406: "it does not answer in the form strata asked for",
	410: "it blocks this content",
	422: "it does not accept this content id",
	429: "too many requests",
	451: "it blocks this content for legal reasons",
	500: "it broke while answering",
	501: "it does not offer this",
	502: "the server behind it did not answer",
	503: "it is overloaded or being maintained",
	504: "the server behind it took too long",
}

const (
	// shortRest is how long a host is left alone that said "too many requests" without
	// saying for how long.
	shortRest = time.Minute
	// longestRest bounds what a host can ask for, so that a faulty or hostile answer
	// cannot silence a row for good.
	longestRest = 24 * time.Hour
)

// rest notes that a host asked to be left alone for wait; 0 means it did not say how long.
// The wish is kept through the plugin's host (sdk.Rest) and in no variable: the next call
// keeps to it, and so does a strata that was stopped and started since.
func (n *network) rest(out sdk.Sink, host string, wait time.Duration) {
	if wait <= 0 {
		wait = shortRest
	}
	if err := sdk.Rest(n.host, host, wait); err != nil {
		sdk.Tracef(out, "strata could not keep the wish of %s for quiet for the next time (%v).", host, err)
	}
}

// paused returns how much longer a host wants to be left alone, rounded up to seconds. A
// store that cannot be read counts as no wish, and the trace says so.
func (n *network) paused(out sdk.Sink, host string) time.Duration {
	wait, err := sdk.Resting(n.host, host)
	if err != nil {
		sdk.Tracef(out, "What strata kept of the wish of %s for quiet cannot be read (%v): it asks as if for the first time.", host, err)
	}
	return wait
}

// retryAfter reads how long a busy server wants to be left alone: Retry-After as seconds
// or as a date (RFC 9110 section 10.2.3). 0 means it did not say.
func retryAfter(h sdk.Header, now time.Time) time.Duration {
	value := strings.TrimSpace(h.Get("Retry-After"))
	var wait time.Duration
	if delta, err := strconv.ParseInt(value, 10, 64); err == nil {
		wait = seconds(delta, longestRest)
	} else if at, err := time.Parse("Mon, 02 Jan 2006 15:04:05 GMT", value); err == nil {
		wait = at.Sub(now)
	}
	return min(max(wait, 0), longestRest).Truncate(time.Second)
}

// seconds turns a number of seconds from a header field into a duration of at most most,
// which cannot overflow.
func seconds(n int64, most time.Duration) time.Duration {
	return time.Duration(min(max(n, 0), int64(most/time.Second))) * time.Second
}
