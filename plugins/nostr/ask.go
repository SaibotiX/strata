package nostr

// One conversation with a relay (NIP-01): connect, one REQ, events until EOSE, CLOSE,
// leave. What a relay may say meanwhile, and what strata makes of it:
//
//	EVENT   for strata's subscription: an event, read in event.go. For any other: ignored.
//	EOSE    "end of stored events": the answer is over. Its hints (NIP-67) are believed:
//	        "more" and "auth" say the answer is not whole, "finish" that it is.
//	CLOSED  the relay "refuses to fulfill" the request: the relay's failure, by its prefix
//	        "auth-required:" a login it wants (NIP-42), "rate-limited:" a wish for quiet.
//	NOTICE  "human-readable": shown, and nothing else. A relay that only notices and then
//	        falls silent or hangs up has failed, with its notice in the words.
//	AUTH    a challenge (NIP-42). Relays send it to everybody on connecting: that alone is
//	        no refusal, and strata, which has no key and signs nothing, goes on.
//
// The whole answer has one deadline, set when the REQ goes out: a relay that sends events
// one by one cannot stretch it, and the events it may send have a number.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// subscription is the id of strata's one subscription: fixed text, nothing drawn.
	subscription = "strata"
	// answerPatience is what a relay gets from the REQ to its EOSE.
	answerPatience = 12 * time.Second
	// locateLimit is how many events are asked for by a SHA-256. It is far above what one
	// file has and below the 500 and more that relays state as the most they send
	// ("max_limit" in their information documents), so that fewer events than this mean
	// the relay sent all it has.
	locateLimit = 100
	// searchLimit is the most events asked for by words.
	searchLimit = 50
	// maxNotices is how many notices of one conversation are shown.
	maxNotices = 4
)

// filter is the one filter of strata's REQ. A search is NIP-50's.
type filter struct {
	Kinds  []int    `json:"kinds"`
	X      []string `json:"#x,omitempty"`
	Search string   `json:"search,omitempty"`
	Limit  int      `json:"limit"`
}

// answer is what a relay said to one question.
type answer struct {
	// events are the file events that fit the question and name an address strata
	// accepts, in the relay's order.
	events []event
	limit  int  // the limit that was asked for
	got    int  // events the relay sent for the subscription
	odd    int  // messages that could not be read, and events that do not fit the question
	ended  bool // EOSE came
	// more says the relay has more than it sent: its "more" hint, or more events than
	// were asked for. finished is its "finish" hint, withheld its "auth" hint.
	more, finished, withheld bool
}

// empty reports whether the answer is the relay's "no": it looked, and showed nothing.
func (a answer) empty() bool {
	return a.ended && a.got == 0 && a.odd == 0 && !a.more && !a.withheld
}

// whole reports whether the relay sent every event it has for the question, so that an
// address no event names any more is gone from it. Fewer events than the limit mean that
// (NIP-01), unless the relay says otherwise; an event that could not be read may have
// named any address, and a relay whose events do not fit the question did not answer it.
func (a answer) whole() bool {
	return a.ended && a.odd == 0 && !a.more && !a.withheld && (a.finished || a.got < a.limit)
}

// conversation is the state of one question while its answer comes in.
type conversation struct {
	out  sdk.Sink
	r    relay
	hash string    // the SHA-256 every event must carry; "" for a question by words
	now  time.Time // against which dates are judged
	answer
	notices    int
	lastNotice string
	challenged bool
	stray      int // messages that were not about strata's question
	// Events that fit the question and yet are not reported, by reason.
	torn, mute, refused int
}

// ask puts one question to a relay and returns its answer. With an error the answer holds
// what the relay showed before things went wrong: an event it showed, it showed.
func (n *network) ask(ctx context.Context, out sdk.Sink, r relay, f filter, hash string) (answer, error) {
	c := &conversation{out: out, r: r, hash: hash, now: n.host.Now(), answer: answer{limit: f.Limit}}
	s, err := n.connect(ctx, out, r)
	if err != nil {
		return c.answer, err
	}
	err = c.hold(n.host, s, f)
	c.sum()
	var refused *refusal
	switch {
	case err == nil:
		s.leave([]byte(`["CLOSE","` + subscription + `"]`))
	case errors.As(err, &refused):
		s.leave(nil) // the subscription is over, the connection is in order
	default:
		s.hangUp()
	}
	switch {
	case ctx.Err() != nil:
		// The caller gave up and the connection was closed under the conversation: the
		// relay is not to blame for how that looked.
		return c.answer, ctx.Err()
	case err != nil:
		traceFailure(out, r.host, err)
		n.note(out, r.host, err)
	}
	return c.answer, err
}

// hold sends the REQ and reads until the answer is over.
func (c *conversation) hold(host sdk.Host, s *socket, f filter) error {
	req, err := json.Marshal([]any{"REQ", subscription, f})
	if err != nil {
		return err
	}
	if err := s.conn.SetDeadline(host.Now().Add(answerPatience)); err != nil {
		return err
	}
	sdk.Tracef(c.out, "> %s", req)
	if err := s.send(opText, req); err != nil {
		return err
	}
	for {
		text, long, err := s.message()
		if err != nil {
			return c.cutShort(err)
		}
		if done, err := c.hear(text, long); done || err != nil {
			return err
		}
	}
}

// hear takes one message of the relay. done says the answer is over.
func (c *conversation) hear(text []byte, long bool) (done bool, err error) {
	var parts []json.RawMessage
	if long || !utf8.Valid(text) || json.Unmarshal(text, &parts) != nil || len(parts) < 2 {
		c.odd++ // unreadable: it may have been anything, an event for this question too
		return false, nil
	}
	var verb, second string
	if json.Unmarshal(parts[0], &verb) != nil || json.Unmarshal(parts[1], &second) != nil {
		c.odd++
		return false, nil
	}
	switch {
	case verb == "NOTICE":
		c.lastNotice = clean(second, 200)
		if c.notices++; c.notices <= maxNotices {
			sdk.Tracef(c.out, "< %s says: %q", c.r.host, c.lastNotice)
		}
	case verb == "AUTH":
		if !c.challenged {
			sdk.Tracef(c.out, "< %s asks who is calling (a login, NIP-42). strata has none to give and goes on: many relays ask everybody.", c.r.host)
		}
		c.challenged = true
	case second != subscription:
		c.stray++ // an answer to a question strata did not ask
	case verb == "EVENT":
		c.got++
		if c.got > c.limit {
			c.more = true // it does not keep to the limit: enough is read
			return true, nil
		}
		if len(parts) < 3 {
			c.odd++
			return false, nil
		}
		c.take(parts[2])
	case verb == "EOSE":
		c.ended = true
		var hints []string
		if len(parts) > 2 && json.Unmarshal(parts[2], &hints) == nil {
			for _, hint := range hints {
				switch hint {
				case "more":
					c.more = true
				case "finish":
					c.finished = true
				case "auth":
					c.withheld = true
				}
			}
		}
		return true, nil
	case verb == "CLOSED":
		var said, params string
		if len(parts) > 2 {
			json.Unmarshal(parts[2], &said)
		}
		if len(parts) > 3 {
			json.Unmarshal(parts[3], &params)
		}
		return true, c.refuse(said, params)
	default:
		c.stray++
	}
	return false, nil
}

// take reads one event of the subscription and keeps it if it fits the question.
func (c *conversation) take(raw json.RawMessage) {
	e, ok := readEvent(raw, c.now)
	switch {
	case !ok:
		c.odd++
	case e.torn:
		c.torn++
	case c.hash != "" && e.hash != c.hash:
		c.odd++ // the relay did not filter by the name asked for
	case len(e.addresses) == 0 && e.refused > 0:
		c.refused++
	case len(e.addresses) == 0:
		c.mute++
	default:
		c.events = append(c.events, e)
	}
}

// refusal is the error of a relay that closed strata's subscription instead of answering.
type refusal struct{ error }

func (r *refusal) Unwrap() error { return r.error }

// refuse turns a CLOSED into the error to report. Its message is "a machine-readable
// single-word prefix followed by a : and then a human-readable message" (NIP-01).
func (c *conversation) refuse(said, params string) error {
	said = clean(said, 200)
	prefix, _, _ := strings.Cut(said, ":")
	switch strings.ToLower(strings.TrimSpace(prefix)) {
	case "auth-required":
		// A plain failure, not sdk.ErrAuth: strata gave no login, so none was refused.
		return &refusal{fmt.Errorf("%s answers only after a login, and strata does not log in (it says %q)", c.r.host, said)}
	case "rate-limited":
		return &refusal{sdk.Busy(backOff(params), "%s wants fewer questions (it says %q)", c.r.host, said)}
	}
	return &refusal{fmt.Errorf("%s refused the question (it says %q)", c.r.host, said)}
}

// cutShort says what it means that the connection ended before the answer did.
func (c *conversation) cutShort(err error) error {
	noticed := ""
	if c.lastNotice != "" {
		noticed = fmt.Sprintf("; its last notice was %q", c.lastNotice)
	}
	var closed *closure
	var late interface{ Timeout() bool }
	switch {
	case errors.As(err, &closed) && closed.code == tryLater:
		return sdk.Busy(0, "%v before it finished its answer%s", err, noticed)
	case errors.As(err, &late) && late.Timeout():
		return fmt.Errorf("%s did not finish its answer within %s%s: %w", c.r.host, answerPatience, noticed, err)
	case noticed != "" || closed != nil:
		return fmt.Errorf("%v before it finished its answer%s", err, noticed)
	}
	return err
}

// sum traces what came of the conversation, in one line and one more for each kind of
// event that was left out.
func (c *conversation) sum() {
	got := fmt.Sprintf("%d %s", min(c.got, c.limit), plural(c.got, "event", "events"))
	switch {
	case c.ended && c.got == 0:
		sdk.Tracef(c.out, "< %s: EOSE without an event: it has none for this question", c.r.host)
	case c.ended:
		sdk.Tracef(c.out, "< %s: %s, then EOSE", c.r.host, got)
	case c.got > c.limit:
		sdk.Tracef(c.out, "< %s: %s, more than were asked for: strata stops reading", c.r.host, got)
	case c.got > 0:
		sdk.Tracef(c.out, "< %s: %s, and no end of the answer", c.r.host, got)
	}
	note := func(n int, one, many string) {
		if n > 0 {
			sdk.Tracef(c.out, "%d %s", n, plural(n, one, many))
		}
	}
	note(c.refused, "event names no address strata passes on (only http and https addresses of public hosts, without a login): left out.",
		"events name no address strata passes on (only http and https addresses of public hosts, without a login): left out.")
	note(c.mute, "event names no address at all: left out.", "events name no address at all: left out.")
	note(c.torn, "event states more than one SHA-256 for one file: left out.", "events state more than one SHA-256 for one file: left out.")
	note(c.odd, "message could not be read or did not fit the question: left out, and nothing is concluded from what is missing.",
		"messages could not be read or did not fit the question: left out, and nothing is concluded from what is missing.")
	note(c.stray, "message answered a question strata did not ask: ignored.", "messages answered questions strata did not ask: ignored.")
	switch {
	case c.withheld:
		sdk.Tracef(c.out, "%s says it may show more to someone who logs in.", c.r.host)
	case c.more && c.ended:
		sdk.Tracef(c.out, "%s says it has more events than it sent.", c.r.host)
	}
}
