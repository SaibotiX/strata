package internetarchive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

// ask is one source row being asked during one operation: what both sources need to put a
// request to the archive and to report what came back.
type ask struct {
	net *network
	out sdk.Sink
	row sdk.Source
	// host is the one host this source talks to.
	host string
}

func (a *ask) tracef(format string, args ...any) { sdk.Tracef(a.out, format, args...) }

// found reports a copy this source holds or points to.
func (a *ask) found(s sdk.Sighting) {
	s.Source = a.row.ID
	a.out.Found(s)
}

// reply is the archive's answer to one request.
type reply struct {
	status int
	header sdk.Header
	body   []byte // read only when the status is 200
}

const (
	// listAnswer is the most that is read of an answer that lists a few dozen records: a
	// search, or the captures of one address.
	listAnswer = 1 << 20
	// itemAnswer is the most that is read of an item's record. It lists every file of the
	// item, and an item of some ten thousand files is rare but real.
	itemAnswer = 8 << 20
	// maxAddress is the longest address the archive may give for a capture.
	maxAddress = 2048
	// maxTitle is the most of a title that is passed on, in characters.
	maxTitle = 200
)

// errTooLarge says that an answer is longer than strata reads.
var errTooLarge = errors.New("the answer is larger than strata reads")

// get puts one GET to the source's host and reads at most `most` bytes of a 200. shown is
// what the trace says was asked: the target itself where the plugin built all of it, and a
// form with the link masked where it holds a link of the user's. No request sets
// User-Agent: the core names strata and its home there, as the archive asks of programs.
func (a *ask) get(ctx context.Context, target, shown string, most int) (*reply, error) {
	a.tracef("> GET %s", shown)
	res, err := a.net.host.Fetch(ctx, sdk.Request{URL: target})
	if err != nil {
		a.tracef("< %s: no answer (%v)", a.host, err)
		return nil, err
	}
	defer res.Body.Close()
	r := &reply{status: res.Status, header: res.Header}
	if res.Status != 200 {
		return r, nil
	}
	r.body, err = io.ReadAll(io.LimitReader(res.Body, int64(most)+1))
	if err != nil {
		a.tracef("< %s: 200, but the answer broke off", a.host)
		return nil, fmt.Errorf("the answer of %s broke off: %w", a.host, err)
	}
	if len(r.body) > most {
		a.tracef("< %s: 200, but the answer is larger than the %d MiB strata reads", a.host, most>>20)
		return nil, fmt.Errorf("%s: %w (%d MiB)", a.host, errTooLarge, most>>20)
	}
	return r, nil
}

// decode reads a JSON answer into v.
func (a *ask) decode(r *reply, v any) error {
	if err := json.Unmarshal(r.body, v); err != nil {
		a.tracef("< %s: 200, but not the JSON this service answers with", a.host)
		return a.unreadable(r.body)
	}
	return nil
}

// unreadable is the error for an answer that is not what the archive documents.
func (a *ask) unreadable(body []byte) error {
	if strings.HasPrefix(strings.TrimSpace(string(body[:min(len(body), 64)])), "<") {
		return fmt.Errorf("%s answered with a web page instead of data: it may be under maintenance, or want a browser", a.host)
	}
	return fmt.Errorf("%s answered something strata cannot read: its interface may have changed", a.host)
}

// refused turns an answer that is neither a yes nor a no into the error to report. A busy
// archive is said to be busy, with the pause it asked for: the core keeps to it.
func (a *ask) refused(r *reply) error {
	said := fmt.Sprintf("%s answered %d", a.host, r.status)
	if why := reasons[r.status]; why != "" {
		said += " (" + why + ")"
	}
	if r.status == 429 || (r.status == 503 && r.header.Get("Retry-After") != "") {
		wait := retryAfter(r.header, a.net.host.Now())
		if wait == 0 {
			a.tracef("< %s: %d, it wants to be left alone for a while", a.host, r.status)
			return sdk.Busy(0, "%s", said)
		}
		a.tracef("< %s: %d, it wants to be left alone for %s", a.host, r.status, wait)
		return sdk.Busy(wait, "%s and wants to be left alone for %s", said, wait)
	}
	a.tracef("< %s: %d", a.host, r.status)
	return errors.New(said)
}

// reasons says in plain words what the HTTP status codes mean that the archive may answer
// when it does not do what was asked.
var reasons = map[int]string{
	400: "it did not understand the request",
	401: "it wants a login",
	403: "it refuses access",
	404: "it has no such page",
	429: "too many requests",
	451: "withheld for legal reasons",
	500: "it broke while answering",
	502: "the server behind it did not answer",
	503: "it is overloaded or being maintained",
	504: "the server behind it took too long",
}

// longestRest bounds the pause the archive can ask for, so that a faulty or hostile answer
// cannot silence a source for good.
const longestRest = 24 * time.Hour

// retryAfter reads how long a busy server wants to be left alone: Retry-After as seconds or
// as a date (RFC 9110 section 10.2.3). 0 means it did not say.
func retryAfter(h sdk.Header, now time.Time) time.Duration {
	var wait time.Duration
	value := strings.TrimSpace(h.Get("Retry-After"))
	if delta, err := strconv.ParseInt(value, 10, 64); err == nil {
		wait = time.Duration(min(max(delta, 0), int64(longestRest/time.Second))) * time.Second
	} else if at := httpDate(value); !at.IsZero() {
		wait = at.Sub(now)
	}
	return min(max(wait, 0), longestRest).Truncate(time.Second)
}

// httpDate parses a date in one of the three forms HTTP allows (RFC 9110 section 5.6.7).
// It returns the zero time for anything else.
func httpDate(value string) time.Time {
	for _, layout := range []string{"Mon, 02 Jan 2006 15:04:05 GMT", time.RFC850, time.ANSIC} {
		if t, err := time.Parse(layout, value); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// archiveBorn is the start of the year the archive began. Nothing it holds arrived earlier.
var archiveBorn = time.Date(1996, 1, 1, 0, 0, 0, 0, time.UTC)

// plausible returns a date only if the archive can vouch for it: not before the archive
// existed, not after now. Anything else is a fault or a lie, and no date at all.
func (n *network) plausible(t time.Time) time.Time {
	if t.Before(archiveBorn) || t.After(n.host.Now()) {
		return time.Time{}
	}
	return t.UTC()
}

// text is a JSON value read as text. The archive writes sizes and times as strings in one
// place and as numbers in another, and a field with one value in most records holds a list
// in some: a number is read as its digits, a list as its first entry, anything else as "".
type text string

func (t *text) UnmarshalJSON(raw []byte) error {
	*t = ""
	var value any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&value) != nil {
		return nil
	}
	if list, isList := value.([]any); isList && len(list) > 0 {
		value = list[0]
	}
	switch v := value.(type) {
	case string:
		*t = text(v)
	case json.Number:
		*t = text(v.String())
	}
	return nil
}

// clip makes a title fit: one line, no control characters, at most maxTitle characters.
func clip(title string) string {
	title = strings.Join(strings.FieldsFunc(title, func(r rune) bool { return r < 0x20 || r == 0x7f }), " ")
	title = strings.TrimSpace(title)
	if utf8.RuneCountInString(title) <= maxTitle {
		return title
	}
	return string([]rune(title)[:maxTitle-1]) + "…"
}

// isHex reports whether s is a digest of n bytes in lower-case hexadecimal.
func isHex(s string, n int) bool {
	if len(s) != 2*n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
