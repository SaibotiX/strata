package bluesky

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/SaibotiX/strata/sdk"
)

// survey is one call of Locate or Check: what is remembered while it lasts, and nothing
// longer. An account is resolved once in a call, however many rows and links name it, and
// its server asked once about a blob; a host that did not answer is not waited for a second
// time; and nobody new is asked once the call has used the time it may take.
type survey struct {
	net   *network
	ctx   context.Context
	out   sdk.Sink
	began time.Time

	accounts  once[account]      // by the account as it was written
	documents once[document]     // by the account's id: a row by handle and a link by id name one account
	blobs     once[blobAnswer]   // by server, account and blob: a row and a link can ask for the same
	records   once[recordAnswer] // by server, account, collection and key: two links can name one record

	mu     sync.Mutex
	silent map[string]error // host -> why it did not answer in this call
}

func (n *network) begin(ctx context.Context, out sdk.Sink) *survey {
	return &survey{net: n, ctx: ctx, out: out, began: n.host.Now(), silent: map[string]error{}}
}

// askUntil is how long into a call somebody new is still asked. The core gives a call 45
// seconds, and the Host gives a server ten to accept a connection. Only a few are asked at
// a time (sideBySide), so hosts that do not answer can use up the time of those whose turn
// comes after them; a plugin file built with an older sdk even asks them one after another,
// so three such hosts are enough. The accounts that are not reached before this point are
// told that they were not asked, where they would otherwise be cut off without a word.
const askUntil = 30 * time.Second

// errOutOfTime is the failure of an account or link that was not asked.
var errOutOfTime = fmt.Errorf("not asked this time: the accounts before it took the time one survey has (%w)", context.DeadlineExceeded)

// late reports whether the call has used the time in which it starts new questions.
func (s *survey) late() bool { return s.net.host.Now().Sub(s.began) >= askUntil }

// once keeps what a call found out, so that it is asked for one time: by whoever comes
// first, while the others wait for that answer.
type once[T any] struct {
	mu    sync.Mutex
	slots map[string]*slot[T]
}

type slot[T any] struct {
	do    sync.Once
	value T
	err   error
}

func (o *once[T]) get(key string, find func() (T, error)) (T, error) {
	o.mu.Lock()
	if o.slots == nil {
		o.slots = map[string]*slot[T]{}
	}
	s := o.slots[key]
	if s == nil {
		s = &slot[T]{}
		o.slots[key] = s
	}
	o.mu.Unlock()
	s.do.Do(func() {
		// A fault while finding out is the failure of everyone who waits for the answer:
		// without this, sync.Once would count the question as answered, with nothing.
		defer func() {
			if fault := recover(); fault != nil {
				s.err = fmt.Errorf("the bluesky plugin broke while asking (%v): a fault in the plugin, not in what was asked", fault)
			}
		}()
		s.value, s.err = find()
	})
	return s.value, s.err
}

// request is one HTTP request and how much of its answer is read.
type request struct {
	method string
	host   string // the host asked: for traces, pauses and the memory of who was silent
	url    string
	// follow lets the Host follow redirects. Only the file a handle's host publishes is
	// asked for so: the specification of handles allows redirects there. Everywhere else a
	// redirect is the answer, and nobody else learns the question.
	follow bool
	// read says of which answers the body is read, and limit how much of it at most.
	read  func(status int) bool
	limit int64
}

// reply is the answer to a request.
type reply struct {
	status int
	header sdk.Header
	body   []byte // nil where the request did not ask for it
}

// Limits on what is read of an answer. An account's document is a few hundred bytes, a
// record at most a megabyte, an error a line; anything larger is a mistake or an attack.
const (
	maxHandleFile = 4 << 10
	maxDocument   = 256 << 10
	maxRecord     = 2 << 20
	maxError      = 8 << 10
)

// send puts one request and traces it. It returns an error for a host that did not answer
// and for one that asked for a pause; every other answer is the caller's to read.
func (s *survey) send(q request) (*reply, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	if wait := s.net.paused(s.out, q.host); wait > 0 {
		sdk.Tracef(s.out, "%s is not asked: it wanted to be left alone, for another %s.", q.host, wait)
		return nil, sdk.Busy(wait, "%s asked to be left alone for another %s", q.host, wait)
	}
	s.mu.Lock()
	why, silent := s.silent[q.host]
	s.mu.Unlock()
	if silent {
		sdk.Tracef(s.out, "%s is not asked again: it did not answer a moment ago.", q.host)
		return nil, why
	}
	if s.late() {
		return nil, errOutOfTime
	}
	sdk.Tracef(s.out, "> %s %s", q.method, q.url)
	res, err := s.net.host.Fetch(s.ctx, sdk.Request{
		Method: q.method,
		URL:    q.url,
		// Without a content coding a stated size is that of the blob, not of a packed form.
		Header:     map[string]string{"Accept-Encoding": "identity"},
		NoRedirect: !q.follow,
	})
	if err != nil {
		sdk.Tracef(s.out, "< %s: no answer (%s)", q.host, clean(err.Error(), 200))
		if s.ctx.Err() == nil {
			s.mu.Lock()
			s.silent[q.host] = err
			s.mu.Unlock()
		}
		return nil, err
	}
	defer res.Body.Close()
	r := &reply{status: res.Status, header: res.Header}
	if r.status == 429 || (r.status == 503 && r.header.Get("Retry-After") != "") {
		return nil, s.busy(q.host, r)
	}
	if q.read == nil || !q.read(r.status) {
		return r, nil // the body stays unread: strata asks whether, not for what
	}
	r.body, err = io.ReadAll(io.LimitReader(res.Body, q.limit+1))
	switch {
	case err != nil:
		sdk.Tracef(s.out, "< %s: %d, but the answer broke off", q.host, r.status)
		return nil, fmt.Errorf("the answer of %s broke off: %w", q.host, err)
	case int64(len(r.body)) > q.limit:
		sdk.Tracef(s.out, "< %s: %d, with more than strata reads of such an answer", q.host, r.status)
		return nil, fmt.Errorf("%s answered with more than the %d KiB strata reads of such an answer", q.host, q.limit>>10)
	}
	return r, nil
}

// busy notes the pause a host asked for and returns the error that says so.
func (s *survey) busy(host string, r *reply) error {
	now := s.net.host.Now()
	wait := retryAfter(r.header.Get("Retry-After"), now)
	if wait == 0 {
		wait = untilReset(r.header.Get("RateLimit-Reset"), now)
	}
	if wait == 0 {
		sdk.Tracef(s.out, "< %s: %d, too many questions: it wants to be left alone for a while", host, r.status)
		s.net.rest(s.out, host, 0)
		return sdk.Busy(0, "%s answered %d, too many questions", host, r.status)
	}
	sdk.Tracef(s.out, "< %s: %d, too many questions: it wants to be left alone for %s", host, r.status, wait)
	s.net.rest(s.out, host, wait)
	return sdk.Busy(wait, "%s answered %d, too many questions, and wants to be left alone for %s", host, r.status, wait)
}

// xrpcError is how a server of the AT Protocol says why it did not do what was asked: a
// name for programs and a sentence for people (the specification of XRPC, "Error Responses").
type xrpcError struct {
	Name    string `json:"error"`
	Message string `json:"message"`
}

// errorOf reads the error in an answer. Servers behind a proxy answer with pages of their
// own instead: then there is none.
func errorOf(r *reply) xrpcError {
	var said xrpcError
	if json.Unmarshal(r.body, &said) != nil {
		return xrpcError{}
	}
	return said
}

// meanings says in plain words what a status means that is neither a yes nor a no.
var meanings = map[int]string{
	400: "it did not take the question",
	401: "it wants a login, which strata does not have",
	403: "it refuses to answer this",
	404: "it has no such service: it may be no server of the AT Protocol",
	405: "it does not take this kind of question",
	451: "withheld for legal reasons",
	500: "it broke while answering",
	501: "it does not offer this",
	502: "the server behind it did not answer",
	503: "it is overloaded or being maintained",
	504: "the server behind it took too long",
}

// refusal turns an answer that is neither a yes nor a no into the error to report: the
// status in plain words, and what the server itself said, cleaned.
func refusal(host string, r *reply) error {
	said := host + " answered " + strconv.Itoa(r.status)
	if r.status/100 == 3 {
		return errors.New(said + ", which sends strata on to another address: strata asks a server at its own address only")
	}
	if meaning := meanings[r.status]; meaning != "" {
		said += ", " + meaning
	}
	if e := errorOf(r); e.Name != "" || e.Message != "" {
		said += "; it says " + strconv.Quote(clean(strings.TrimSpace(e.Name+": "+e.Message), 200))
	}
	// A plain failure, for 401 and 403 too: the contract's class for a refusal is "the
	// login was refused", and strata gave no login.
	return errors.New(said)
}

// clean makes text from outside fit to show: valid UTF-8, on one line, without characters
// that do not print or that turn the direction of text, and no longer than most runes.
func clean(wire string, most int) string {
	words := strings.FieldsFunc(strings.ToValidUTF8(wire, "�"), func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	})
	text := []rune(strings.Join(words, " "))
	if len(text) > most {
		text = append(text[:most], '…')
	}
	return string(text)
}

const (
	// shortRest is how long a host is left alone that said "too many" without saying for
	// how long.
	shortRest = time.Minute
	// longestRest bounds what a host can ask for, so that a faulty or hostile answer
	// cannot silence it for good.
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

// untilReset reads when a host's count of requests starts anew. The servers of Bluesky say
// so in every answer, as a moment in seconds since 1970; the draft that names
// the field has seconds from now. Both are read. 0 means it did not say.
func untilReset(value string, now time.Time) time.Duration {
	seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || seconds <= 0 {
		return 0
	}
	if moment := time.Unix(seconds, 0); moment.After(born) {
		return min(max(moment.Sub(now), 0), longestRest).Truncate(time.Second)
	}
	return time.Duration(min(seconds, int64(longestRest/time.Second))) * time.Second
}

// retryAfter reads how long a busy host wants to be left alone: seconds or a date (RFC 9110
// section 10.2.3). 0 means it did not say.
func retryAfter(value string, now time.Time) time.Duration {
	var wait time.Duration
	if delta, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil {
		wait = time.Duration(min(max(delta, 0), int64(longestRest/time.Second))) * time.Second
	} else if at, err := time.Parse("Mon, 02 Jan 2006 15:04:05 GMT", strings.TrimSpace(value)); err == nil {
		wait = at.Sub(now)
	}
	return min(max(wait, 0), longestRest).Truncate(time.Second)
}
