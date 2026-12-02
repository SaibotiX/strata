// Package sdktest lets a network plugin be tested without a network: a fake Host with
// scripted TCP conversations, HTTP origins served in memory, nodes that answer packets
// (Answer), text records a test sets, a
// clock the test moves, waits that take no time, random bytes known in advance, a store that lasts as long as the
// Host, and a Sink that records what the plugin reports. A plugin's namers are run as
// strata runs them (Name), over input a reference tool can be given too (Pattern).
//
// The fake Host holds the plugin to the Reach of its manifest, with the code the real host
// decides by: a plugin that contacts a host or port its manifest does not list fails its
// test. What it cannot know is where a name leads: that an address the plugin chose itself
// is out on the internet is checked for names only by the real host. A plugin whose
// manifest allows every public host on a port is handed its addresses by others: one that
// is written as this computer or its local network is refused as the real host refuses it,
// and the test goes on.
package sdktest

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/SaibotiX/strata/internal/host"
	"github.com/SaibotiX/strata/sdk"
)

// Host is a fake sdk.Host. The zero value is not usable; make one with NewHost.
type Host struct {
	t     testing.TB
	reach host.Reach

	mu        sync.Mutex
	settings  sdk.Settings
	now       time.Time
	drawn     int                        // how many random bytes were counted out so far
	chosen    []byte                     // random bytes the test chose: handed out first
	peers     map[string]*peer           // "host:port" -> scripted TCP peer
	shown     map[string]sdk.Certificate // "host:port" -> the certificate a test gave that peer
	origins   map[string]http.Handler    // host -> HTTP origin
	requests  []sdk.Request
	kept      map[string]kept                  // key -> what the plugin stored there
	broken    error                            // what Load and Store fail with, if the test broke the store
	stateOps  int                              // how often the plugin loaded or stored
	texts     map[string]text                  // name -> what a lookup of its text records gives
	lookups   []string                         // every name whose text records the plugin looked up, in order
	deadlines []time.Duration                  // how far ahead of the clock each connection deadline was set
	waits     []time.Duration                  // how long the plugin waited each time
	meanwhile func(time.Duration)              // what a test has happen while the plugin waits
	answers   map[string]func([]byte) [][]byte // "host:port" -> who takes the packets sent there
	leads     map[string]netip.Addr            // host name -> the address a test said its packets go to
	unled     map[string]netip.Addr            // host name -> the address the fake made up for it
	sent      []Packet                         // every packet the plugin sent, in order
	sockets   int                              // packet sockets the plugin opened and has not closed
	socketed  bool                             // the plugin opened a packet socket at all
	pacing    host.PacketPace                  // how many packets leave in a second, by the host's clock
	speed     int                              // how much faster than real time a deadline is waited out
	spared    time.Duration                    // a deadline no further ahead than this is not hurried
	within    time.Duration                    // nor is one further ahead than this, unless it is 0
	spareFrom time.Duration                    // a deadline from this far ahead,
	spareTo   time.Duration                    // to this far, is not hurried either (Spare)
	noPackets error                            // what Packets fails with, if the test said so
	open      sync.WaitGroup                   // peers still talking
}

// NewHost returns a Host for the plugin with manifest m: no settings, nobody to talk to, the
// clock at Epoch and Random counting from 1. The plugin may contact what the Reach of m
// allows under the settings of the moment, and nothing else. When the test ends, the Host
// fails it if a scripted conversation was left unfinished.
func NewHost(t testing.TB, m sdk.Manifest) *Host {
	t.Helper()
	reach, err := host.NewReach(m)
	if err != nil {
		t.Fatalf("the manifest's Reach cannot be read: %v", err)
	}
	h := &Host{t: t, reach: reach, now: Epoch, speed: 1, peers: map[string]*peer{}, origins: map[string]http.Handler{},
		texts: map[string]text{}, kept: map[string]kept{}, shown: map[string]sdk.Certificate{},
		answers: map[string]func([]byte) [][]byte{}, leads: map[string]netip.Addr{}, unled: map[string]netip.Addr{}}
	t.Cleanup(h.verify)
	return h
}

// admit holds the plugin to its manifest, as the real host does. own says that the plugin
// chose the destination itself: then a refusal is the plugin's fault and fails the test.
// Where a server's redirect led there, the refusal is only the answer the plugin gets, as
// it is live; and so it is where the manifest allows every public host on that port, since
// then the one thing refused is an address that is not public, which somebody else chose.
func (h *Host) admit(name string, port int, own bool) error {
	h.mu.Lock()
	settings := h.settings
	h.mu.Unlock()
	_, err := h.reach.Admit(settings, name, port)
	if err != nil && own && !h.reach.AnyPublic(port, false) {
		h.t.Errorf("%v", err)
	}
	return err
}

// Epoch is where a new Host's clock stands.
var Epoch = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

// Set replaces the settings the plugin sees.
func (h *Host) Set(s sdk.Settings) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.settings = s
}

// SetNow moves the clock to t.
func (h *Host) SetNow(t time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.now = t
}

// Advance moves the clock forward.
func (h *Host) Advance(d time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.now = h.now.Add(d)
}

// Hurry makes waiting for a connection deadline, and for the end of a request's patience
// (Request.Patience), pass factor times faster than real time, so that a test of a server
// that falls silent need not sit out the plugin's whole patience. It hurries every wait:
// what HurryOver and HurryUnder spared before is spared no longer.
func (h *Host) Hurry(factor int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.speed, h.spared, h.within = max(factor, 1), 0, 0
}

// HurryOver is Hurry for the deadlines that lie further ahead than spared; one that lies
// nearer is waited out in real time. A plugin that gives a greeting seconds and an answer
// minutes is tested so: the long wait that is meant to run out is hurried, and the short
// one, which must hold while the far end answers, keeps its room on a busy machine.
//
// Called beside HurryUnder it hurries one length alone, what lies further ahead than
// spared and no further than within: answers gathered for ten seconds, where a step of
// three seconds must hold and a login of twelve too. The factor named last holds.
func (h *Host) HurryOver(spared time.Duration, factor int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.speed, h.spared = max(factor, 1), spared
}

// HurryUnder is Hurry for the deadlines that lie no further ahead than within; one that
// lies further is waited out in real time. It is HurryOver the other way round, for a
// plugin whose wait that is meant to run out is the shorter one: answers gathered for ten
// seconds behind a login that has twelve. Beside HurryOver, see there.
func (h *Host) HurryUnder(within time.Duration, factor int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.speed, h.within = max(factor, 1), within
}

// Spare takes one band of lengths out of what is hurried: a deadline that lies from as far
// ahead as from to as far as to is waited out in real time, whatever Hurry, HurryOver and
// HurryUnder say. It is for a plugin with a wait that must hold between two that are meant
// to run out: a node given two seconds and answers gathered for thirty are hurried, and
// the ten seconds a handshake has are spared. Hurry leaves the band as it is; to of 0
// spares nothing any more.
func (h *Host) Spare(from, to time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.spareFrom, h.spareTo = from, to
}

// pace returns how much faster than real time a wait of ahead passes. The caller holds
// h.mu.
func (h *Host) pace(ahead time.Duration) time.Duration {
	if ahead <= h.spared || (h.within > 0 && ahead > h.within) || (h.spareTo > 0 && ahead >= h.spareFrom && ahead <= h.spareTo) {
		return 1
	}
	return time.Duration(max(h.speed, 1))
}

// Deadlines returns, for every deadline the plugin set on a connection, how far ahead of
// the host's clock it lay: the patience the plugin gave its peer each time.
func (h *Host) Deadlines() []time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]time.Duration(nil), h.deadlines...)
}

// Settings implements sdk.Host.
func (h *Host) Settings() sdk.Settings {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.settings
}

// Now implements sdk.Host.
func (h *Host) Now() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now
}

// Wait implements sdk.Host without waiting: it returns at once, moves the clock on by d,
// so that the plugin finds the time passed that it waited for, and keeps d for the test
// (Waits). What a test wants to happen in that time it says with Meanwhile. A plugin that paces what it sends is so tested in no time, and its test says
// how long it would have waited. Several goroutines that wait side by side move the clock
// by the sum of their waits: a test holds a plugin to Waits, not to the clock. A context
// that has ended ends the wait as it does live, with its error and nothing waited.
func (h *Host) Wait(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil || d <= 0 {
		return err
	}
	h.mu.Lock()
	h.waits = append(h.waits, d)
	meanwhile := h.meanwhile
	h.mu.Unlock()
	if meanwhile != nil {
		meanwhile(d)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.now = h.now.Add(d)
	return nil
}

// Meanwhile has f run each time the plugin waits (Wait), before the wait is over, and tells
// it how long the wait is: what f does happens while the plugin waits, as another call
// beside this one would live. A plugin that waits for another call's work is tested so,
// since a wait of the kit takes no time in which anything else could happen. f may call
// the plugin and the Host; a wait inside it runs f again, so a test that needs it once
// takes it away there, with nil.
func (h *Host) Meanwhile(f func(d time.Duration)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.meanwhile = f
}

// Waits returns how long the plugin waited each time it asked its Host to wait, in order.
func (h *Host) Waits() []time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]time.Duration(nil), h.waits...)
}

// Random implements sdk.Host with bytes a test knows in advance: 1, 2, 3 and so on, counted
// on from call to call. The first sixteen a plugin draws are 01 to 10 in hex, the next four
// 11 to 14. So a fixture can say byte for byte what the plugin sends, and a plugin that
// should have drawn again and did not sends something else than its fixture. After 255 the
// count goes on in other steps, of 3 for the next 256 bytes, then of 5, and so on (0, 3, 6
// follow 255), so that an id of sixteen bytes does not come a second time in a test, as it
// never does live: a plugin that knows its open questions by such ids would lose one from
// sight.
func (h *Host) Random(p []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range p {
		if len(h.chosen) > 0 {
			p[i], h.chosen = h.chosen[0], h.chosen[1:]
			continue
		}
		h.drawn++
		p[i] = byte(h.drawn * (2*(h.drawn>>8) + 1))
	}
}

// drew reports whether the plugin has asked for random bytes of the count.
func (h *Host) drew() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.drawn > 0
}

// SetRandom chooses the random bytes the plugin draws next: Random hands out these, in
// order and across as many calls as they last, and then counts on where it stood. For a
// capture that depends on what the client drew, such as a server's answer to the key of a
// handshake: the test hands the plugin the key the capture was made with. A second call
// replaces what the first left over.
func (h *Host) SetRandom(next []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.chosen = append([]byte(nil), next...)
}

// kept is one value the plugin stored, and the moment it lasts until; the zero time is for
// good.
type kept struct {
	value []byte
	until time.Time
}

// Load implements sdk.Host over what the plugin stored on this Host, by the host's clock:
// a value is gone once the test moved the clock to the time it was kept until. A test
// that needs something kept from before stores it here itself, and reads here what the
// plugin left. What is kept lasts as long as the Host: a plugin opened on it a second
// time finds it, as it does after strata was started again, or at its next call as a file.
func (h *Host) Load(key string) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stateOps++
	if h.broken != nil {
		return nil, h.broken
	}
	entry, ok := h.kept[key]
	if !ok || !host.KeptLasts(entry.until, h.now) {
		return nil, nil
	}
	return bytes.Clone(entry.value), nil
}

// Store implements sdk.Host with the bounds the real host keeps: what strata would refuse
// is refused here in the same words, and what was kept stays. See Load.
func (h *Host) Store(key string, value []byte, until time.Time) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stateOps++
	if h.broken != nil {
		return h.broken
	}
	entries, size := 0, int64(0)
	for k, entry := range h.kept {
		switch {
		case !host.KeptLasts(entry.until, h.now):
			delete(h.kept, k) // what has passed its time counts for nothing
		case k != key:
			entries++
			size += host.KeptSize(k, entry.value)
		}
	}
	if len(value) == 0 || !host.KeptLasts(until, h.now) {
		delete(h.kept, key)
		return nil
	}
	if err := host.AdmitKept(key, value, entries, size); err != nil {
		return err
	}
	h.kept[key] = kept{value: bytes.Clone(value), until: until}
	return nil
}

// Claim implements sdk.Host over the same store, in one step under the host's lock: of two
// goroutines that claim one key, one is told true.
func (h *Host) Claim(key string, value []byte, until time.Time) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stateOps++
	if h.broken != nil {
		return false, h.broken
	}
	if len(value) == 0 || !host.KeptLasts(until, h.now) {
		return false, fmt.Errorf("a claim of %q with nothing to keep there, or until a moment that has passed", key)
	}
	entries, size := 0, int64(0)
	for k, entry := range h.kept {
		switch {
		case !host.KeptLasts(entry.until, h.now):
			delete(h.kept, k)
		case k == key:
			return false, nil
		default:
			entries++
			size += host.KeptSize(k, entry.value)
		}
	}
	if err := host.AdmitKept(key, value, entries, size); err != nil {
		return false, err
	}
	h.kept[key] = kept{value: bytes.Clone(value), until: until}
	return true, nil
}

// FailStore breaks the store: from now on Load and Store fail with err, as a store does
// that cannot be read and takes nothing, and what was kept stays as it was. nil mends
// it. What a plugin keeps is a memory, so a plugin on such a host must answer all the
// same and say in its trace what it could not read or keep.
func (h *Host) FailStore(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.broken = err
}

// touchedState reports whether the plugin has loaded or stored anything.
func (h *Host) touchedState() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stateOps > 0
}

// text is the scripted answer to one lookup of text records.
type text struct {
	records []string
	err     error
}

// TXT sets the text records the domain name system holds for name, as LookupTXT returns
// them. A name nobody set has none, as most names out there have none.
func (h *Host) TXT(name string, records ...string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.texts[strings.ToLower(name)] = text{records: records}
}

// FailTXT makes the lookup of name's text records fail with err, as it does when nobody
// answers such questions: sdk.ErrUnreachable is what the real host wraps then.
func (h *Host) FailTXT(name string, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.texts[strings.ToLower(name)] = text{err: err}
}

// Lookups returns every name whose text records the plugin looked up, in order and as the
// name service is asked: in lower case and in ASCII.
func (h *Host) Lookups() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.lookups...)
}

// LookupTXT implements sdk.Host with the records a test set (TXT, FailTXT). The manifest's
// Reach decides as it does live: a lookup under a label the manifest does not list fails
// the test, and a name that is no host's is refused with the real host's words.
func (h *Host) LookupTXT(ctx context.Context, name string) ([]string, error) {
	asked, listed, err := h.reach.AdmitText(name)
	if err != nil {
		if !listed {
			h.t.Errorf("%v", err)
		}
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lookups = append(h.lookups, asked)
	answer := h.texts[asked]
	return append([]string(nil), answer.records...), answer.err
}

// Requests returns every HTTP request the plugin made, in order.
func (h *Host) Requests() []sdk.Request {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]sdk.Request(nil), h.requests...)
}

// Handle serves an HTTP origin in memory: every Fetch whose URL names host, over http or https
// and on any port, is answered by handler. A plugin that asks its rows side by side calls
// handlers side by side: one that counts or records what it was asked guards that with a
// lock, or the race detector fails the test. Two things a real server can do need a word:
//
//   - A server that never answers: let the handler wait for r.Context() to end. Fetch then
//     fails with the context's error, as a deadline would make it.
//   - An answer that breaks off: set the BreakAfter header field to a number of bytes. The
//     plugin can read that much of the body and then gets io.ErrUnexpectedEOF.
func (h *Host) Handle(host string, handler http.Handler) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.origins[strings.ToLower(host)] = handler
}

// BreakAfter is a response header field a test handler sets to make the body break off
// after that many bytes. It is not passed on to the plugin.
const BreakAfter = "Sdktest-Break-After"

// maxRedirects is how many redirects Fetch follows, like the real host.
const maxRedirects = 10

// Fetch implements sdk.Host. A host nobody handles cannot be reached, and one the manifest
// does not list is refused: on the plugin's own request that fails the test, on a redirect
// it is the error the plugin gets.
//
// A request that names its patience (Request.Patience) is given up when that has passed,
// in the real host's words. Hurry, HurryOver and HurryUnder shorten it as they shorten a
// deadline.
func (h *Host) Fetch(ctx context.Context, req sdk.Request) (*sdk.Response, error) {
	if req.Patience <= 0 {
		return h.fetch(ctx, req)
	}
	h.mu.Lock()
	speed := h.pace(req.Patience)
	h.mu.Unlock()
	bound, release := context.WithTimeout(ctx, req.Patience/speed)
	defer release()
	res, err := h.fetch(bound, req)
	if err != nil && bound.Err() == context.DeadlineExceeded && ctx.Err() == nil {
		peer := req.URL
		if u, parseErr := url.Parse(req.URL); parseErr == nil && u.Host != "" {
			peer = u.Host
		}
		err = host.Late(peer, req.Patience)
	}
	return res, err
}

// fetch is one request under the context it is given.
func (h *Host) fetch(ctx context.Context, req sdk.Request) (*sdk.Response, error) {
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	target := req.URL
	body := req.Body
	for hop := 0; ; hop++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		u, err := url.Parse(target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return nil, fmt.Errorf("%q is not an http or https address", target)
		}
		port := map[string]int{"http": 80, "https": 443}[u.Scheme]
		if u.Port() != "" {
			if port, err = strconv.Atoi(u.Port()); err != nil {
				return nil, fmt.Errorf("%q is not an http or https address", target)
			}
		}
		if err := h.admit(u.Hostname(), port, hop == 0); err != nil {
			return nil, err
		}
		h.mu.Lock()
		handler := h.origins[strings.ToLower(u.Hostname())]
		h.requests = append(h.requests, sdk.Request{Method: method, URL: target, Header: req.Header, Body: body,
			NoRedirect: req.NoRedirect, Patience: req.Patience})
		h.mu.Unlock()
		if handler == nil {
			return nil, fmt.Errorf("%w: no test origin handles %s", sdk.ErrUnreachable, u.Hostname())
		}
		r := httptest.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
		for k, v := range req.Header {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if err := ctx.Err(); err != nil {
			return nil, err // the handler waited the caller's patience out
		}
		res := w.Result()
		if location := res.Header.Get("Location"); !req.NoRedirect && location != "" && res.StatusCode/100 == 3 && res.StatusCode != http.StatusNotModified {
			if hop == maxRedirects {
				// Like the real host: the class of an unreachable source, and only the
				// host in the text, never an address that may carry a secret.
				return nil, fmt.Errorf("%w: %s (more than %d redirects)", sdk.ErrUnreachable, u.Hostname(), maxRedirects)
			}
			next, err := u.Parse(location)
			if err != nil {
				return nil, fmt.Errorf("fetch %q: bad redirect to %q", target, location)
			}
			target = next.String()
			if res.StatusCode != http.StatusTemporaryRedirect && res.StatusCode != http.StatusPermanentRedirect {
				if method != http.MethodHead {
					method = http.MethodGet
				}
				body = nil
			}
			continue
		}
		body := res.Body
		if limit := res.Header.Get(BreakAfter); limit != "" {
			n, err := strconv.ParseInt(limit, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("the test handler set %s to %q, which is not a number of bytes", BreakAfter, limit)
			}
			res.Header.Del(BreakAfter)
			body = &brokenBody{Reader: io.MultiReader(io.LimitReader(res.Body, n), iotest.ErrReader(io.ErrUnexpectedEOF)), Closer: res.Body}
		}
		header := sdk.Header{}
		for k, v := range res.Header {
			header[strings.ToLower(k)] = v
		}
		return &sdk.Response{Status: res.StatusCode, Header: header, URL: target, Body: body}, nil
	}
}

// brokenBody is a response body that fails part way through.
type brokenBody struct {
	io.Reader
	io.Closer
}

// Certify gives the peer at addr ("host:port") the certificate it shows when a connection
// to it is encrypted, by Dial or by StartTLS. A peer nobody certified shows one the public
// authorities vouch for, with a fingerprint of its own that holds for ninety days from
// Epoch: the mode sdk.TLS takes it, as it takes a real server's. One that shows a
// certificate of its own making is certified so:
//
//	h.Certify("capsule.example:1965", sdk.Certificate{Fingerprint: sdktest.Fingerprint("first"),
//		NotAfter: sdktest.Epoch.AddDate(1, 0, 0)})
//
// The mode sdk.TLS then fails as a real handshake does, sdk.Pinned takes it under that
// fingerprint alone, and sdk.Unverified takes it and tells the plugin (Conn.Certificate).
// Certify it again and the server has replaced its certificate, or somebody stands in
// between. What the kit does not play is a pin that names the authority which signed a
// server's certificate: that is the real host's to check.
func (h *Host) Certify(addr string, shown sdk.Certificate) {
	h.t.Helper()
	if err := host.CheckSecurity(sdk.Security{Mode: sdk.Pinned, Pin: shown.Fingerprint}); err != nil {
		h.t.Fatalf("the certificate of %s needs a fingerprint as strata writes one (sdktest.Fingerprint makes one): %q is none", addr, shown.Fingerprint)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.shown[strings.ToLower(addr)] = shown
}

// Fingerprint makes the fingerprint of a certificate for a test, a different one for each
// word: what a real one is, a SHA-256 in lower-case hex.
func Fingerprint(word string) string { return host.Fingerprint([]byte(word)) }

// encrypt is the handshake of an encrypted connection with the peer at addr: it holds
// the certificate that peer shows against the mode the plugin asked for, in the real
// host's words.
func (h *Host) encrypt(addr string, sec sdk.Security) (*sdk.Certificate, error) {
	if err := host.CheckSecurity(sec); err != nil {
		return nil, err
	}
	h.mu.Lock()
	shown, certified := h.shown[strings.ToLower(addr)]
	h.mu.Unlock()
	if !certified {
		shown = sdk.Certificate{Fingerprint: Fingerprint("sdktest: the certificate of " + strings.ToLower(addr)),
			NotAfter: Epoch.AddDate(0, 0, 90), Vouched: true}
	}
	var refusal error
	switch {
	case sec.Mode == sdk.TLS && !shown.Vouched:
		refusal = fmt.Errorf("no public authority vouches for its certificate")
	case sec.Mode == sdk.Pinned:
		refusal = host.MeetsPin(sec.Pin, shown.Fingerprint, false)
	}
	if refusal != nil {
		return nil, fmt.Errorf("%w: no trusted encrypted connection with %s (%v)", sdk.ErrUnreachable, addr, refusal)
	}
	return &shown, nil
}

// Serve lets the plugin dial addr ("host:port"): every Dial to it starts handler on the
// far end of an in-memory connection. sec says how the peer begins: sdk.Plain, or sdk.TLS
// for one that is encrypted from the first byte. A Dial that is plain where the peer
// encrypts, or the other way round, fails as a real handshake would; which encrypted mode
// a plugin may dial with is decided by the certificate the peer shows (Certify).
//
// The connection has no buffer, which a socket has: a write waits until the other end
// reads. A handler that writes while the plugin writes (a greeting sent before the login
// is read, an answer sent before a pong is read) holds both ends until a deadline, where a
// real server would not. Let such a handler read on a goroutine of its own, or read what
// the plugin sends before it writes on.
func (h *Host) Serve(addr string, sec sdk.SecurityMode, handler func(conn net.Conn)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.peers[strings.ToLower(addr)] = &peer{mode: sec, handler: handler}
}

// Script lets the plugin dial addr and hold the conversation written in script, once per
// call to Script (a second Dial needs a second Script). Each line of script is one of:
//
//	< text        the peer sends the line, CRLF terminated
//	> text        the peer expects exactly this line from the plugin
//	! starttls    the plugin must upgrade the connection with StartTLS here
//	! starttls refused
//	              the same, but the upgrade fails as an untrusted certificate would
//	! send path   the peer sends the bytes of the file at path exactly as they are
//	              (for binary bodies; the path is relative to the test's package)
//	! close       the peer hangs up
//	! break       the peer's stream breaks: the plugin's read fails
//	              (io.ErrUnexpectedEOF) where "! close" ends it (io.EOF). That is a
//	              connection that was reset, or an encrypted one cut inside a record;
//	              one dropped between two records reads at the real host as "! close"
//	! advance 90s the host's clock moves on by that much: a server that took its time
//	! ends lf     from here on a line ends in LF alone, as an ADC message does
//	! ends |      or in the text given, as an NMDC command ends in "|"
//	! ends crlf   or in CR LF again, as every script begins
//
// Blank lines and lines starting with # are ignored. The test fails if the plugin says
// something else, or if the conversation is not finished when the test ends. The connection
// has no buffer: a plugin that sends several commands before it reads (a pipeline) needs all
// their > lines before the first < line that answers them.
//
// A script that begins with "! ends" speaks a protocol whose lines end otherwise from its
// first byte. Such a line is held to its ending exactly: where a line ends in LF, a plugin
// that sends CR LF said something else. Lines that end in CR LF are read as before, with or
// without the CR.
//
// A script is a conversation that runs to its end. Two things it cannot play are for Serve:
// a line that ends in spaces (every line of a script is trimmed), and a peer the plugin
// hangs up on while it is still sending, as a plugin does with an answer beyond its bounds
// (the script then fails the test, at a < line or at "! send").
func (h *Host) Script(addr string, sec sdk.SecurityMode, script string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	key := strings.ToLower(addr)
	p := h.peers[key]
	if p == nil || p.handler != nil {
		p = &peer{mode: sec}
		h.peers[key] = p
	}
	p.scripts = append(p.scripts, script)
}

type peer struct {
	mode    sdk.SecurityMode
	handler func(net.Conn)
	scripts []string // conversations not yet started, in order
}

// Dial implements sdk.Host. An address the manifest does not list is refused and fails the
// test.
func (h *Host) Dial(ctx context.Context, addr string, sec sdk.Security) (sdk.Conn, error) {
	name, portText, err := net.SplitHostPort(addr)
	port, portErr := strconv.Atoi(portText)
	if err != nil || portErr != nil || name == "" {
		return nil, fmt.Errorf("%q is not an address like host:port", addr)
	}
	if err := h.admit(name, port, true); err != nil {
		return nil, err
	}
	h.mu.Lock()
	p := h.peers[strings.ToLower(addr)]
	if p == nil {
		h.mu.Unlock()
		return nil, fmt.Errorf("%w: no test peer serves %s", sdk.ErrUnreachable, addr)
	}
	if (sec.Mode == sdk.Plain) != (p.mode == sdk.Plain) {
		h.mu.Unlock()
		return nil, fmt.Errorf("%w: %s expects a %s connection, the plugin opened a %s one", sdk.ErrUnreachable, addr, p.mode, sec.Mode)
	}
	var script *string
	if p.handler == nil {
		if len(p.scripts) == 0 {
			h.mu.Unlock()
			return nil, fmt.Errorf("%w: every scripted conversation with %s was already used", sdk.ErrUnreachable, addr)
		}
		script = &p.scripts[0]
		p.scripts = p.scripts[1:]
	}
	h.mu.Unlock()
	var shown *sdk.Certificate
	if sec.Mode != sdk.Plain {
		if shown, err = h.encrypt(addr, sec); err != nil {
			if script != nil { // the conversation never began: its script is still to come
				h.mu.Lock()
				p.scripts = append([]string{*script}, p.scripts...)
				h.mu.Unlock()
			}
			return nil, err
		}
	}
	near, far := net.Pipe()
	c := &conn{Conn: near, host: h, addr: addr, shown: shown, scripted: script != nil, upgrades: make(chan chan error), closed: make(chan struct{})}
	h.open.Add(1)
	go func() {
		defer h.open.Done()
		defer far.Close()
		if script != nil {
			h.play(addr, *script, far, c)
			return
		}
		p.handler(far)
	}()
	return c, nil
}

// conn is the plugin's end of a fake connection.
type conn struct {
	net.Conn
	host      *Host
	addr      string           // the peer, as it was dialled
	shown     *sdk.Certificate // what the peer showed when the connection was encrypted
	scripted  bool             // the peer follows a script, which decides about upgrades
	upgrades  chan chan error  // StartTLS asks the scripted peer and gets its verdict
	closed    chan struct{}    // closed when the plugin hangs up
	closeOnce sync.Once
	deadline  time.Time   // the last deadline, a moment on the host's clock; guarded by host.mu
	broke     atomic.Bool // the scripted peer broke the connection off ("! break")
}

func (c *conn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// SetDeadline takes a moment on the host's clock, as the contract says, and waits that long
// in real time (or less, after Hurry). A deadline can be set after the far end hung up, as
// on a socket: what the peer said last is still to be read.
func (c *conn) SetDeadline(t time.Time) error {
	c.host.mu.Lock()
	c.deadline = t
	if t.IsZero() {
		c.host.mu.Unlock()
		return c.hungUpOn(c.Conn.SetDeadline(t))
	}
	ahead := t.Sub(c.host.now)
	c.host.deadlines = append(c.host.deadlines, ahead)
	speed := c.host.pace(ahead)
	c.host.mu.Unlock()
	return c.hungUpOn(c.Conn.SetDeadline(time.Now().Add(ahead / speed)))
}

// hungUpOn is the answer to setting a deadline: an in-memory connection refuses one once
// either end is closed, a socket only once the plugin closed its own.
func (c *conn) hungUpOn(err error) error {
	if !errors.Is(err, io.ErrClosedPipe) {
		return err
	}
	select {
	case <-c.closed:
		return err
	default:
		return nil
	}
}

// Read reads as the connection does. A read that ran out moves the host's clock to its
// deadline, since that much time has passed when a real one runs out: a plugin that
// counts what is left of a session finds it used up in a test too. A peer that broke the
// connection off ("! break" in a script) is read as a stream that did not end properly.
func (c *conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF && c.broke.Load() {
		err = io.ErrUnexpectedEOF
	}
	c.ranOut(err)
	return n, err
}

// Write writes as the connection does, and moves the clock as Read does.
func (c *conn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.ranOut(err)
	return n, err
}

// ranOut moves the host's clock to this connection's deadline if err says that it passed.
// The clock never moves back: of several goroutines whose reads run out side by side, the
// one that waited longest says what time it is.
func (c *conn) ranOut(err error) {
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		return
	}
	c.host.mu.Lock()
	defer c.host.mu.Unlock()
	if c.deadline.After(c.host.now) {
		c.host.now = c.deadline
	}
}

// Certificate implements sdk.Conn.
func (c *conn) Certificate() (sdk.Certificate, bool) {
	if c.shown == nil {
		return sdk.Certificate{}, false
	}
	return *c.shown, true
}

// StartTLS upgrades at once with a peer that is a handler. A scripted peer must be at a
// "! starttls" line: it lets the upgrade go on or, with "refused", fail. Either way the
// certificate the peer shows is then held against the mode, as Dial holds it.
func (c *conn) StartTLS(ctx context.Context, sec sdk.Security) error {
	if sec.Mode == sdk.Plain {
		return errors.New("StartTLS needs a mode that encrypts, not \"plain\"")
	}
	if c.shown != nil {
		return errors.New("the connection is already encrypted")
	}
	if c.scripted {
		verdict := make(chan error, 1)
		select {
		case c.upgrades <- verdict:
			if err := <-verdict; err != nil {
				return err
			}
		case <-c.closed:
			return fmt.Errorf("%w: the connection is closed", sdk.ErrUnreachable)
		case <-time.After(scriptPatience):
			return fmt.Errorf("%w: the test peer did not expect a TLS upgrade at this point of its script", sdk.ErrUnreachable)
		}
	}
	shown, err := c.host.encrypt(c.addr, sec)
	if err != nil {
		return err
	}
	c.shown = shown
	return nil
}

// play runs one scripted conversation on the peer's end.
func (h *Host) play(addr, script string, far net.Conn, near *conn) {
	r := bufio.NewReader(far)
	ending := "\r\n"
	// next reads one line of the plugin's, without its ending.
	next := func() (string, error) {
		if ending == "\r\n" {
			got, err := r.ReadString('\n')
			return strings.TrimRight(got, "\r\n"), err
		}
		var got string
		for !strings.HasSuffix(got, ending) {
			more, err := r.ReadString(ending[len(ending)-1])
			got += more
			if err != nil {
				return got, err
			}
		}
		return strings.TrimSuffix(got, ending), nil
	}
	for n, line := range strings.Split(script, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		verb, text, _ := strings.Cut(line, " ")
		far.SetDeadline(time.Now().Add(scriptPatience))
		switch verb {
		case "<":
			if _, err := io.WriteString(far, text+ending); err != nil {
				h.t.Errorf("%s, script line %d: the plugin hung up before %q could be sent", addr, n+1, text)
				return
			}
		case ">":
			got, err := next()
			if err != nil && got == "" {
				h.t.Errorf("%s, script line %d: expected %q, but the plugin sent nothing more", addr, n+1, text)
				return
			}
			if got != text {
				h.t.Errorf("%s, script line %d: expected %q, the plugin sent %q", addr, n+1, text, got)
				return
			}
		case "!":
			switch text {
			case "starttls", "starttls refused":
				select {
				case verdict := <-near.upgrades:
					if text == "starttls" {
						verdict <- nil
					} else {
						verdict <- fmt.Errorf("%w: no trusted encrypted connection with %s (the test peer refused the upgrade)", sdk.ErrUnreachable, addr)
					}
				case <-near.closed:
					h.t.Errorf("%s, script line %d: the plugin did not call StartTLS", addr, n+1)
					return
				case <-time.After(scriptPatience):
					h.t.Errorf("%s, script line %d: the plugin did not call StartTLS", addr, n+1)
					return
				}
			case "close":
				return
			case "break":
				near.broke.Store(true)
				return
			default:
				if length, isAdvance := strings.CutPrefix(text, "advance "); isAdvance {
					d, err := time.ParseDuration(strings.TrimSpace(length))
					if err != nil || d <= 0 {
						h.t.Errorf("%s, script line %d: %q is no time to move the clock on by, such as 90s", addr, n+1, length)
						return
					}
					h.Advance(d)
					continue
				}
				if how, isEnding := strings.CutPrefix(text, "ends "); isEnding {
					switch how = strings.TrimSpace(how); how {
					case "crlf":
						ending = "\r\n"
					case "lf":
						ending = "\n"
					default:
						ending = how
					}
					continue
				}
				path, isSend := strings.CutPrefix(text, "send ")
				if !isSend {
					h.t.Errorf("%s, script line %d: unknown directive %q", addr, n+1, text)
					return
				}
				raw, err := os.ReadFile(strings.TrimSpace(path))
				if err != nil {
					h.t.Errorf("%s, script line %d: %v", addr, n+1, err)
					return
				}
				if _, err := far.Write(raw); err != nil {
					h.t.Errorf("%s, script line %d: the plugin hung up while %s was being sent", addr, n+1, path)
					return
				}
			}
		default:
			h.t.Errorf("%s, script line %d: lines start with <, > or !, not %q", addr, n+1, verb)
			return
		}
	}
	// The script is over: anything further from the plugin is unexpected, except hanging up.
	far.SetDeadline(time.Now().Add(scriptPatience))
	if extra, _ := next(); strings.TrimSpace(extra) != "" {
		h.t.Errorf("%s: after the script ended the plugin still sent %q", addr, extra)
	}
}

// scriptPatience bounds how long a scripted peer waits for the plugin, so that a plugin
// that stops talking fails the test instead of hanging it.
const scriptPatience = 5 * time.Second

// verify runs when the test ends.
func (h *Host) verify() {
	done := make(chan struct{})
	go func() { h.open.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * scriptPatience):
		h.t.Errorf("a test peer is still waiting: the plugin left a connection open")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sockets > 0 {
		h.t.Errorf("the plugin left %d socket(s) for packets open: one is closed before the call that opened it returns", h.sockets)
	}
	for addr, p := range h.peers {
		if len(p.scripts) > 0 {
			h.t.Errorf("%s: %d scripted conversation(s) never took place", addr, len(p.scripts))
		}
	}
}

// Packet is one packet a plugin sent through a socket of the fake Host.
type Packet struct {
	// To is where the plugin sent it, as the plugin wrote it.
	To   string
	Data []byte
}

// Answer puts a node at addr ("host:port") that takes the packets a plugin sends there:
// each one is handed to answer, and every packet answer returns comes back to the socket
// it was sent from, in order and at once, from that node's address. nil is a node that
// says nothing, which is also what an address nobody was put at is: a packet into the
// void is sent and never answered, as it is live, and Sent lists it.
//
// answer runs on the plugin's goroutine, inside Send. A plugin that asks from several
// goroutines calls it from several: one that counts or records takes a lock.
//
// Written as an address, addr is one that is out on the internet where the manifest allows
// only those ("udp:public"): the ranges kept for documentation are not, to the fake Host as
// to the real one. A name leads to the address the test gave it (Leads).
func (h *Host) Answer(addr string, answer func(packet []byte) [][]byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.answers[strings.ToLower(addr)] = answer
}

// Leads says which address the packets to a host's name go to, as a lookup of the name
// would: the node's answers then come from that address with the port that was written
// to, and it is that address the plugin may be refused for. A name nobody said this of
// leads to 192.0.2.1, the next one to 192.0.2.2 and so on, in the order the plugin first
// wrote to them: addresses that are nobody's, and not out on the internet.
func (h *Host) Leads(name, address string) {
	h.t.Helper()
	ip, err := netip.ParseAddr(address)
	if err != nil {
		h.t.Fatalf("%q is no address a name could lead to", address)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.leads[strings.ToLower(name)] = ip.Unmap()
}

// Sent returns every packet the plugin sent, over all its sockets, in order.
func (h *Host) Sent() []Packet {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]Packet(nil), h.sent...)
}

// openedSocket reports whether the plugin has opened a socket for packets.
func (h *Host) openedSocket() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.socketed
}

// FailPackets makes Packets fail with err from now on, as it does on a computer that opens
// no socket for packets, or under a transport that carries none; nil mends it. A plugin
// that asks by packets and by connections shows so that the one still answers without the
// other. An error a real host would give wraps sdk.ErrUnreachable.
func (h *Host) FailPackets(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.noPackets = err
}

// Packets implements sdk.Host with a socket whose far ends are the nodes of Answer. It
// holds the plugin to what the real host holds it to: the manifest's Reach under "udp:",
// the length of a packet, the pace of sending, and hearing nobody it did not write to.
func (h *Host) Packets() (sdk.PacketConn, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.noPackets != nil {
		return nil, h.noPackets
	}
	h.sockets++
	h.socketed = true
	return &packets{host: h, arrived: make(chan struct{}, 1), closed: make(chan struct{}), named: map[string]netip.Addr{}}, nil
}

// packets is the plugin's end of a fake socket.
type packets struct {
	host    *Host
	arrived chan struct{} // has room for one: something lies in inbox
	closed  chan struct{} // closed when the plugin closes the socket

	// guarded by host.mu
	named    map[string]netip.Addr // the names this socket sent to, and where each led
	inbox    []heard
	deadline time.Time // a moment on the host's clock; zero for none
	until    time.Time // the same moment in real time, as far as it is hurried
	done     bool
}

// heard is one packet that came back.
type heard struct {
	from string
	data []byte
}

// Destination implements sdk.PacketConn, as the real host does: a name leads somewhere
// only once the socket sent a packet to it.
func (c *packets) Destination(addr string) string {
	name, portText, err := net.SplitHostPort(addr)
	port, portErr := strconv.Atoi(portText)
	if err != nil || portErr != nil || port < 1 || port > 65535 {
		return ""
	}
	ip, err := netip.ParseAddr(name)
	if err != nil {
		c.host.mu.Lock()
		known, sent := c.named[name]
		c.host.mu.Unlock()
		if !sent {
			return ""
		}
		ip = known
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)).String()
}

// Send implements sdk.PacketConn.
func (c *packets) Send(ctx context.Context, addr string, p []byte) error {
	h := c.host
	if len(p) > sdk.PacketLimit {
		return fmt.Errorf("a packet holds at most %d bytes, not %d", sdk.PacketLimit, len(p))
	}
	name, portText, err := net.SplitHostPort(addr)
	port, portErr := strconv.Atoi(portText)
	if err != nil || portErr != nil || name == "" || port < 1 || port > 65535 {
		return fmt.Errorf("%q is not an address like host:port", addr)
	}
	h.mu.Lock()
	settings := h.settings
	h.mu.Unlock()
	local, err := h.reach.AdmitPackets(settings, name, port)
	if err != nil {
		// As for a connection: a plugin that may write to every public address is handed
		// its addresses by others, and a refusal of one is only the answer it gets.
		if !h.reach.AnyPublic(port, true) {
			h.t.Errorf("%v", err)
		}
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	h.mu.Lock()
	select {
	case <-c.closed:
		h.mu.Unlock()
		return net.ErrClosed
	default:
	}
	ip, isAddress := netip.ParseAddr(name)
	if isAddress != nil {
		given, said := h.leads[strings.ToLower(name)]
		made, before := h.unled[strings.ToLower(name)]
		switch {
		case said && !local && !host.IsPublic(given):
			h.mu.Unlock()
			return h.reach.TooNear(name)
		case said:
			ip = given
		case before:
			ip = made
		default:
			ip = netip.AddrFrom4([4]byte{192, 0, 2, byte(len(h.unled) + 1)})
			h.unled[strings.ToLower(name)] = ip
		}
		c.named[name] = ip.Unmap()
	}
	from := netip.AddrPortFrom(ip.Unmap(), uint16(port)).String()
	// The plugin waits for its turn where it sends faster than the real host lets it:
	// here nobody waits, and the clock moves on by as much.
	if wait := h.pacing.Turn(h.now); wait > 0 {
		h.now = h.now.Add(wait)
	}
	h.sent = append(h.sent, Packet{To: addr, Data: bytes.Clone(p)})
	// Who was put at the address as the plugin wrote it answers, a node that says nothing
	// included; else who was put at the address itself; else a node that was put at a name
	// which leads to this address: it is one host, however a plugin writes it.
	answer, placed := h.answers[strings.ToLower(addr)]
	if !placed {
		answer, placed = h.answers[from]
	}
	for _, names := range []map[string]netip.Addr{h.leads, h.unled} {
		for name, led := range names {
			if !placed && led == ip.Unmap() {
				answer, placed = h.answers[net.JoinHostPort(name, portText)]
			}
		}
	}
	h.mu.Unlock()
	if answer == nil {
		return nil
	}
	back := answer(bytes.Clone(p))
	if len(back) == 0 {
		return nil
	}
	h.mu.Lock()
	for _, packet := range back {
		c.inbox = append(c.inbox, heard{from: from, data: bytes.Clone(packet)})
	}
	h.mu.Unlock()
	select {
	case c.arrived <- struct{}{}:
	default: // the reader is told already
	}
	return nil
}

// Receive implements sdk.PacketConn. With nothing to hear it waits for the deadline in
// real time, hurried as a connection's is, and then moves the host's clock to the
// deadline: that much time has passed when a real socket runs out.
func (c *packets) Receive(p []byte) (int, string, error) {
	h := c.host
	for {
		h.mu.Lock()
		if c.done {
			h.mu.Unlock()
			return 0, "", net.ErrClosed
		}
		if len(c.inbox) > 0 {
			next := c.inbox[0]
			c.inbox = c.inbox[1:]
			h.mu.Unlock()
			return copy(p, next.data), next.from, nil
		}
		deadline, until := c.deadline, c.until
		h.mu.Unlock()
		if c.wait(deadline, until) {
			return 0, "", host.NoAnswer()
		}
	}
}

// wait sleeps until something may be there to hear, and says whether the deadline passed
// instead: then the host's clock stands at the deadline.
func (c *packets) wait(deadline, until time.Time) (ranOut bool) {
	var late <-chan time.Time
	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(until))
		defer timer.Stop()
		late = timer.C
	}
	select {
	case <-c.arrived:
	case <-c.closed:
	case <-late:
		h := c.host
		h.mu.Lock()
		defer h.mu.Unlock()
		// A packet that came in the same moment is heard first, and a deadline set
		// meanwhile is the one that counts.
		if len(c.inbox) == 0 && c.deadline.Equal(deadline) {
			if deadline.After(h.now) {
				h.now = deadline
			}
			return true
		}
	}
	return false
}

// SetDeadline implements sdk.PacketConn; Hurry and Deadlines know it as a connection's.
func (c *packets) SetDeadline(t time.Time) error {
	h := c.host
	h.mu.Lock()
	defer h.mu.Unlock()
	if c.done {
		return net.ErrClosed
	}
	c.deadline, c.until = t, time.Time{}
	if !t.IsZero() {
		ahead := t.Sub(h.now)
		h.deadlines = append(h.deadlines, ahead)
		c.until = time.Now().Add(ahead / h.pace(ahead))
	}
	select {
	case c.arrived <- struct{}{}: // a Receive that waits under the old deadline looks again
	default:
	}
	return nil
}

// Close implements sdk.PacketConn.
func (c *packets) Close() error {
	h := c.host
	h.mu.Lock()
	defer h.mu.Unlock()
	if c.done {
		return net.ErrClosed
	}
	c.done = true
	h.sockets--
	close(c.closed)
	return nil
}
