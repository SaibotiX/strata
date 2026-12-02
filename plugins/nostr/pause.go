package nostr

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// A relay that asks for quiet is left alone until the time it named: by a 429 or a 503
// with Retry-After to the handshake, or by closing strata's subscription as "rate-limited:"
// (NIP-01). The pause is that relay's alone: no call returns it, because the core would
// rest every relay for it. It is kept through the plugin's host (sdk.Rest) and in no
// variable: the next call keeps to it, and so does a strata that was stopped and started
// since.

const (
	// shortRest is how long a relay is left alone that said "too many" without saying for
	// how long.
	shortRest = time.Minute
	// longestRest bounds what a relay can ask for, so that a faulty or hostile answer
	// cannot silence a row for good.
	longestRest = 24 * time.Hour
)

// note keeps the pause a relay asked for, if err is such a request. A store that takes
// nothing costs that politeness and a line of the trace, never the answer.
func (n *network) note(out sdk.Sink, host string, err error) {
	if !errors.Is(err, sdk.ErrBusy) {
		return
	}
	wait, said := sdk.RetryAfter(err)
	if !said {
		wait = shortRest
	}
	if err := sdk.Rest(n.host, host, wait); err != nil {
		sdk.Tracef(out, "strata could not keep the wish of %s for quiet for the next time (%v).", host, err)
	}
}

// paused returns how much longer a relay wants to be left alone, rounded up to seconds. A
// store that cannot be read counts as no wish, and the trace says so.
func (n *network) paused(out sdk.Sink, host string) time.Duration {
	wait, err := sdk.Resting(n.host, host)
	if err != nil {
		sdk.Tracef(out, "What strata kept of the wish of %s for quiet cannot be read (%v): it asks as if for the first time.", host, err)
	}
	return wait
}

// retryAfter reads how long a busy server wants to be left alone: seconds or a date
// (RFC 9110 section 10.2.3). 0 means it did not say.
func retryAfter(value string, now time.Time) time.Duration {
	var wait time.Duration
	if delta, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil {
		wait = time.Duration(min(max(delta, 0), int64(longestRest/time.Second))) * time.Second
	} else {
		for _, layout := range []string{"Mon, 02 Jan 2006 15:04:05 GMT", time.RFC850, time.ANSIC} {
			if at, err := time.Parse(layout, strings.TrimSpace(value)); err == nil {
				wait = at.Sub(now)
			}
		}
	}
	return min(max(wait, 0), longestRest).Truncate(time.Second)
}

// backOff reads the pause of a "rate-limited:" refusal: "a zero-free decimal string of a
// positive integer in milliseconds" (NIP-01). 0 means it did not say.
func backOff(millis string) time.Duration {
	n, err := strconv.ParseInt(millis, 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	// Rounded up to seconds: that is what a pause is kept and reported in.
	wait := time.Duration(min(n, int64(longestRest/time.Millisecond))) * time.Millisecond
	return (wait + time.Second - 1).Truncate(time.Second)
}
