package blossom

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/SaibotiX/strata/sdk"
)

// What BUD-01 says about "HEAD /<sha256>", and what the plugin makes of each answer:
//
//	200       "The blob exists": a yes. Content-Length is the blob's size ("MUST respond
//	          with the same Content-Type and Content-Length headers as GET").
//	3xx       "it MUST redirect to a URL containing the same sha256 hash": a yes if the
//	          address names the hash, and no answer at all if it does not. The address is
//	          read and never asked, unless it is on the server itself (see walk).
//	404, 410  "The blob does not exist": this server's no, and its proof.
//	401, 402, 403   it wants authorisation or payment: neither yes nor no.
//	429, 503  busy.
//
// A server "MAY include a human-readable header X-Reason" with an error; it is shown,
// cleaned and shortened. No answer carries a date BUD-01 defines: "uploaded" exists only
// in the descriptor an upload returns (BUD-02). HTTP's own Last-Modified is taken where a
// server sends it: it is the server's word on since when it holds these bytes.

// reply is what a server said to "do you hold this name?".
type reply struct {
	holds  bool
	size   int64     // 0 when the yes was a redirect: only the store knows the size
	born   time.Time // since when the server says it holds the bytes; zero when it does not say
	holder string
	// marked says the answer carried "Access-Control-Allow-Origin: *", which BUD-01
	// requires "on all responses" and a plain web server rarely sends.
	marked bool
	// elsewhere says the yes is a redirect to another host, which strata did not ask.
	elsewhere bool
}

// nobody is a name no blob has: nobody can make bytes whose SHA-256 is all zeros. A server
// that says yes to it says yes to everything.
var nobody = strings.Repeat("0", 64)

// ask asks one server whether it holds a name. A yes that is a redirect to another host is
// believed only if the server says no to a name nobody holds: a web server that sends every
// address on (to "www.", to a login page) would otherwise hold every file. A yes the server
// gives itself needs no such proof: it states a size, which the core compares.
func (n *network) ask(ctx context.Context, out sdk.Sink, s server, hash string) (reply, error) {
	r, err := n.walk(ctx, out, s, hash, "")
	if err != nil || !r.elsewhere {
		return r, err
	}
	control, err := n.walk(ctx, out, s, nobody, " (a name nobody holds: does it redirect everything?)")
	if err != nil {
		return reply{}, fmt.Errorf("its yes came by a redirect and could not be confirmed: %w", err)
	}
	if control.holds {
		return reply{}, fmt.Errorf("%s redirects every name the same way, also one that nobody holds: "+
			"that is no yes, and the address may not be that of a Blossom server", s.host)
	}
	return r, nil
}

// check asks one server for a name nobody holds, which shows that it can be reached and
// that it does not say yes to everything.
func (n *network) check(ctx context.Context, out sdk.Sink, s server) error {
	r, err := n.walk(ctx, out, s, nobody, " (a name nobody holds)")
	switch {
	case err != nil:
		return err
	case r.holds:
		return fmt.Errorf("%s says it holds a file under a name nobody can hold: it says yes to everything "+
			"and is not a Blossom server, or something in front of it answers in its place", s.host)
	case r.marked:
		sdk.Tracef(out, "%s answers as a Blossom server must: no to a name nobody holds, with the header field BUD-01 asks for.", s.host)
	default:
		sdk.Tracef(out, "%s can be reached and says no to a name nobody holds. It did not send \"Access-Control-Allow-Origin: *\", "+
			"which BUD-01 asks of a Blossom server: any web server answers like this.", s.host)
	}
	return nil
}

// maxDetours is how often a server may send a question on to another address of its own.
const maxDetours = 3

// redirects are the status codes that send a client elsewhere (RFC 9110 section 15.4).
var redirects = map[int]bool{301: true, 302: true, 303: true, 307: true, 308: true}

// walk puts one question to a server and follows it as far as the server itself goes: a
// redirect to the same host (to https, to the address with a file extension) is the
// server's detour and is followed, because the answer is at its end. A redirect to another
// host is the server's answer, as BUD-01 has it, and that host is never contacted: the
// manifest could not name it, and the server has already spoken.
func (n *network) walk(ctx context.Context, out sdk.Sink, s server, hash, note string) (reply, error) {
	target := s.locator(hash)
	for hop := 0; ; hop++ {
		res, err := n.head(ctx, out, s, target, note)
		if err != nil {
			return reply{}, err
		}
		res.Body.Close() // never read: strata asks whether, not for what
		marked := strings.TrimSpace(res.Header.Get("Access-Control-Allow-Origin")) == "*"
		switch {
		case res.Status == 200:
			size, stated := blobSize(res.Header)
			if !stated {
				sdk.Tracef(out, "< %s: 200, but without the size of the blob", s.host)
				return reply{}, fmt.Errorf("%s answered 200 without the size of the blob, which a Blossom server must state "+
					"(BUD-01): that is not taken as a yes", s.host)
			}
			r := reply{holds: true, size: size, born: n.plausible(httpDate(res.Header.Get("Last-Modified"))),
				holder: s.host, marked: marked}
			sdk.Tracef(out, "< %s: 200, %s", s.host, n.describe(r, res.Header))
			return r, nil
		case res.Status == 404 || res.Status == 410:
			sdk.Tracef(out, "< %s: %d, it holds nothing under this name", s.host, res.Status)
			return reply{marked: marked}, nil
		case redirects[res.Status]:
			next, err := sentTo(target, res.Header.Get("Location"))
			if err != nil {
				sdk.Tracef(out, "< %s: %d, a redirect without an address strata can read", s.host, res.Status)
				return reply{}, fmt.Errorf("%s answered %d, a redirect, without an address strata can read", s.host, res.Status)
			}
			there := strings.ToLower(next.Hostname())
			switch {
			case !strings.Contains(strings.ToLower(next.String()), hash):
				sdk.Tracef(out, "< %s: %d to %s, an address that does not name the blob", s.host, res.Status, show(next))
				return reply{}, fmt.Errorf("%s redirects to %s, an address that does not name the blob. A Blossom server may "+
					"only redirect to an address that contains the SHA-256 (BUD-01), so this is neither yes nor no", s.host, hostOf(next))
			case there != s.name:
				sdk.Tracef(out, "< %s: %d to %s, an address that names the blob: a yes, as BUD-01 has it. strata does not go there.",
					s.host, res.Status, hostOf(next))
				return reply{holds: true, holder: s.host + " (kept at " + hostOf(next) + ")", marked: marked, elsewhere: true}, nil
			case hop == maxDetours:
				sdk.Tracef(out, "< %s: %d, sent on once more; strata stops here", s.host, res.Status)
				return reply{}, fmt.Errorf("%s keeps sending the question on to another address of its own", s.host)
			}
			sdk.Tracef(out, "< %s: %d, it sends the question on to its own %s", s.host, res.Status, show(next))
			target = next.String()
		default:
			return reply{}, n.refusal(out, s, res.Status, res.Header)
		}
	}
}

// head sends one HEAD, tracing it. A server that asked to be left alone is not contacted
// before the time it named.
func (n *network) head(ctx context.Context, out sdk.Sink, s server, target, note string) (*sdk.Response, error) {
	if wait := n.paused(out, s.host); wait > 0 {
		sdk.Tracef(out, "%s is not asked: it wanted to be left alone, for another %s.", s.host, wait)
		return nil, sdk.Busy(wait, "%s asked to be left alone for another %s", s.host, wait)
	}
	shown := target
	if u, err := url.Parse(target); err == nil {
		shown = show(u)
	}
	sdk.Tracef(out, "> HEAD %s%s", shown, note)
	res, err := n.host.Fetch(ctx, sdk.Request{
		Method: "HEAD",
		URL:    target,
		// Without a content coding the size is that of the blob and not of a compressed form.
		Header:     map[string]string{"Accept-Encoding": "identity"},
		NoRedirect: true,
	})
	if err != nil {
		sdk.Tracef(out, "< %s: no answer (%v)", s.host, err)
		return nil, err
	}
	return res, nil
}

// sentTo reads where a redirect leads: an http or https address, absolute or relative to
// the one that was asked.
func sentTo(asked, location string) (*url.URL, error) {
	location = strings.TrimSpace(location)
	if location == "" || len(location) > maxAddress {
		return nil, errors.New("no usable address")
	}
	from, err := url.Parse(asked)
	if err != nil {
		return nil, err
	}
	next, err := from.Parse(location)
	if err != nil {
		return nil, err
	}
	if (next.Scheme != "https" && next.Scheme != "http") || !isHostName(strings.ToLower(next.Hostname())) {
		return nil, errors.New("not a web address")
	}
	next.Fragment, next.RawFragment = "", ""
	return next, nil
}

// show renders an address a server sent for a trace: an address from outside may carry a
// signed token, so its login, parameters and fragment are left out.
func show(u *url.URL) string {
	shown := (&url.URL{Scheme: u.Scheme, Host: strings.ToLower(u.Host), Path: u.Path, RawPath: u.RawPath}).String()
	if len(shown) > maxShown {
		shown = strings.ToValidUTF8(shown[:maxShown], "") + "…"
	}
	return shown
}

// maxShown is the most of an address from outside that a trace line shows.
const maxShown = 200

// hostOf names the host of an address a server sent, for people.
func hostOf(u *url.URL) string { return strings.ToLower(u.Host) }

// blobSize reads the size a 200 states for the blob. An answer in a content coding states
// the size of the coded bytes, which is not the blob's.
func blobSize(h sdk.Header) (size int64, stated bool) {
	if coding := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding"))); coding != "" && coding != "identity" {
		return 0, false
	}
	size, err := strconv.ParseInt(strings.TrimSpace(h.Get("Content-Length")), 10, 64)
	if err != nil || size < 0 {
		return 0, false
	}
	return size, true
}

// describe says for the trace what a yes told about the blob.
func (n *network) describe(r reply, h sdk.Header) string {
	said := strconv.FormatInt(r.size, 10) + " bytes"
	if kind := clean(h.Get("Content-Type"), 60); kind != "" {
		said += ", " + kind
	}
	if !r.born.IsZero() {
		said += ", there since " + r.born.Format("2006-01-02")
	}
	// BUD-01: a server may announce with Sunset when it expects to drop a blob.
	if end := httpDate(h.Get("Sunset")); !end.IsZero() {
		said += "; the server expects to drop it on " + end.Format("2006-01-02")
	}
	return said
}

// plausible returns a date only if a copy on a Blossom server can have it: not before
// Blossom existed, not after now. Servers send the Unix epoch and clocks that run ahead;
// neither is a date anybody vouches for.
func (n *network) plausible(t time.Time) time.Time {
	if t.Before(born) || t.After(n.host.Now()) {
		return time.Time{}
	}
	return t.UTC()
}

// meanings says in plain words what a server means by a status that is neither yes nor no.
var meanings = map[int]string{
	400: "it did not understand the question",
	401: "it wants a signed authorisation, which strata does not give",
	402: "it wants to be paid before it answers",
	403: "it refuses to answer this",
	405: "it does not take this kind of question, which a Blossom server must",
	429: "too many questions",
	451: "withheld for legal reasons",
	500: "it broke while answering",
	502: "the server behind it did not answer",
	503: "it is overloaded or being maintained",
	504: "the server behind it took too long",
}

// payments are the header fields a server names its ways of payment in (BUD-07). Their
// values are invoices; only their presence is told.
var payments = []struct{ field, name string }{{"X-Cashu", "Cashu"}, {"X-Lightning", "Lightning"}}

// refusal turns a status that is neither yes nor no into the error to report: what it means
// in words for people, with the server's own reason. It notes the pause a busy server asks
// for.
func (n *network) refusal(out sdk.Sink, s server, status int, h sdk.Header) error {
	said := strconv.Itoa(status)
	if meaning := meanings[status]; meaning != "" {
		said += ", " + meaning
	}
	if status == 402 {
		var ways []string
		for _, p := range payments {
			if h.Get(p.field) != "" {
				ways = append(ways, p.name)
			}
		}
		if len(ways) > 0 {
			said += " (by " + strings.Join(ways, " or ") + ")"
		}
	}
	if reason := clean(h.Get("X-Reason"), 160); reason != "" {
		said += "; it says " + strconv.Quote(reason)
	}
	busy := status == 429 || (status == 503 && h.Get("Retry-After") != "")
	if busy {
		wait := retryAfter(h.Get("Retry-After"), n.host.Now())
		if wait > 0 {
			said += "; it wants to be left alone for " + wait.String()
		}
		sdk.Tracef(out, "< %s: %s", s.host, said)
		n.rest(out, s.host, wait)
		return sdk.Busy(wait, "%s answered %s", s.host, said)
	}
	sdk.Tracef(out, "< %s: %s", s.host, said)
	// A plain failure, for 401, 402 and 403 too: the contract's class for a refusal is
	// "the login was refused", and strata gave this server no login. The words say what
	// the server wants.
	return errors.New(s.host + " answered " + said)
}

// clean makes a header field fit to show: valid UTF-8, on one line, without characters that
// do not print or that turn the direction of text, and no longer than most runes.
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
	// shortRest is how long a server is left alone that said "too many" without saying
	// for how long.
	shortRest = time.Minute
	// longestRest bounds what a server can ask for, so that a faulty or hostile answer
	// cannot silence a row for good.
	longestRest = 24 * time.Hour
)

// rest notes that a server asked to be left alone for wait; 0 means it did not say how long.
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

// paused returns how much longer a server wants to be left alone, rounded up to seconds. A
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
	} else if at := httpDate(value); !at.IsZero() {
		wait = at.Sub(now)
	}
	return min(max(wait, 0), longestRest).Truncate(time.Second)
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
