package web

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// fetch sends one request for the plugin, tracing it as shown. A host that asked to be
// left alone is not contacted before the time it named.
func (n *network) fetch(ctx context.Context, out sdk.Sink, shown string, req sdk.Request) (*sdk.Response, error) {
	host := hostOf(req.URL)
	if wait := n.paused(out, host); wait > 0 {
		sdk.Tracef(out, "%s is not asked: it wanted to be left alone, for another %s.", host, wait)
		return nil, sdk.Busy(wait, "%s asked to be left alone for another %s", host, wait)
	}
	method := req.Method
	if method == "" {
		method = "GET"
	}
	sdk.Tracef(out, "> %s %s", method, shown)
	res, err := n.host.Fetch(ctx, req)
	if err != nil {
		sdk.Tracef(out, "< %s: no answer (%v)", host, err)
		return nil, err
	}
	return res, nil
}

// refusal turns an HTTP status that is neither a yes nor a no into the error to report, and
// notes the pause a busy host asks for.
func (n *network) refusal(out sdk.Sink, host string, status int, header sdk.Header) error {
	said := fmt.Sprintf("%s answered %d", host, status)
	if why := reasons[status]; why != "" {
		said += " (" + why + ")"
	}
	if status == 429 || (status == 503 && header.Get("Retry-After") != "") {
		wait := retryAfter(header, n.host.Now())
		if wait == 0 {
			sdk.Tracef(out, "< %s: %d, it wants to be left alone for a while", host, status)
			n.rest(out, host, 0)
			return sdk.Busy(0, "%s", said)
		}
		sdk.Tracef(out, "< %s: %d, it wants to be left alone for %s", host, status, wait)
		n.rest(out, host, wait)
		return sdk.Busy(wait, "%s and wants to be left alone for %s", said, wait)
	}
	sdk.Tracef(out, "< %s: %d", host, status)
	return errors.New(said)
}

// reasons says in plain words what the HTTP status codes mean that a server may answer
// when it does not do what was asked.
var reasons = map[int]string{
	400: "it did not understand the request",
	401: "it wants a login",
	403: "it refuses access",
	404: "it has no such page",
	405: "it does not take this kind of request",
	410: "it says the page is gone for good",
	429: "too many requests",
	451: "withheld for legal reasons",
	500: "it broke while answering",
	502: "the server behind it did not answer",
	503: "it is overloaded or being maintained",
	504: "the server behind it took too long",
}

const (
	// shortRest is how long a host is left alone that said "too many requests" without
	// saying for how long.
	shortRest = time.Minute
	// longestRest bounds what a host can ask for, so that a faulty or hostile answer
	// cannot silence a source for good.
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

// retryAfter reads how long a busy server wants to be left alone: Retry-After as seconds or
// as a date (RFC 9110 section 10.2.3), and failing that the reset time many APIs send, which
// is either seconds from now or, as at Software Heritage, a Unix time. 0 means it did not say.
func retryAfter(h sdk.Header, now time.Time) time.Duration {
	var wait time.Duration
	if value := strings.TrimSpace(h.Get("Retry-After")); value != "" {
		if delta, err := strconv.ParseInt(value, 10, 64); err == nil {
			wait = seconds(delta)
		} else if at := httpDate(value); !at.IsZero() {
			wait = at.Sub(now)
		}
	} else if reset, err := strconv.ParseInt(strings.TrimSpace(h.Get("X-RateLimit-Reset")), 10, 64); err == nil {
		if reset > unixTimesStart {
			wait = time.Unix(reset, 0).Sub(now)
		} else {
			wait = seconds(reset)
		}
	}
	return min(max(wait, 0), longestRest).Truncate(time.Second)
}

// unixTimesStart tells a Unix time from a number of seconds to wait: no server asks for a
// pause of thirty years.
const unixTimesStart = 1_000_000_000

// seconds turns a number of seconds from a header into a duration that cannot overflow.
func seconds(n int64) time.Duration {
	return time.Duration(min(max(n, 0), int64(longestRest/time.Second))) * time.Second
}

// httpDate parses a date in one of the three forms HTTP allows (RFC 9110 section 5.6.7).
// It returns the zero time for anything else.
func httpDate(text string) time.Time {
	for _, layout := range []string{"Mon, 02 Jan 2006 15:04:05 GMT", time.RFC850, time.ANSIC} {
		if t, err := time.Parse(layout, strings.TrimSpace(text)); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
