// Package host is the real sdk.Host: the only code in strata that opens connections for a
// network plugin. Everything a plugin may reach is decided here, from the Reach list of its
// manifest: one place for permissions, for TLS, and for a privacy transport to take over.
package host

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// Options configure the Host of one network.
type Options struct {
	Manifest sdk.Manifest
	// Settings returns the network's current settings.
	Settings func() sdk.Settings
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// UserAgent is sent with every HTTP request that does not set its own.
	UserAgent string
	// Connect opens the TCP connection to a host the reach rules allowed; nil connects
	// directly. A privacy transport (an anonymising network, a proxy)
	// replaces it.
	Connect ConnectFunc
	// Resolve looks a host name up; nil uses the system resolver. Only the direct
	// Connect uses it, and the packets a plugin sends (sdk.Host.Packets), which go out
	// only where Connect is the direct one.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// LookupTXT looks up the text records of a name; nil uses the system resolver. A
	// transport that replaces Connect brings its own, or text records are not looked up:
	// the system resolver would ask outside the transport.
	LookupTXT func(ctx context.Context, name string) ([]string, error)
	// RootCAs replaces the system's certificate authorities; nil uses the system's.
	RootCAs *x509.CertPool
	// MaxBody caps how much of an HTTP answer a plugin can read; 0 means DefaultMaxBody.
	MaxBody int64
	// ConnectPatience bounds every attempt to connect; 0 means DefaultConnectPatience.
	ConnectPatience time.Duration
	// State is where the plugin keeps what must last beyond a call (sdk.Host.Load and
	// Store); nil keeps nothing, and both then fail.
	State State
}

// State is what one plugin keeps between calls: its own part of the store, which holds it
// to the bounds of the contract.
type State interface {
	Load(key string) ([]byte, error)
	Store(key string, value []byte, until time.Time) error
	Claim(key string, value []byte, until time.Time) (bool, error)
}

// ConnectFunc opens a TCP connection to host:port. local says whether the destination may
// be on this computer or its local network; if it is false, such an address is an error.
// ctx bounds the attempt alone: the connection outlives it.
type ConnectFunc func(ctx context.Context, host string, port int, local bool) (net.Conn, error)

// DefaultConnectPatience is how long a server may take to accept a connection, and again
// to finish the handshake of an encrypted one. Before there is a connection a plugin has
// nothing to set a deadline on, and one run as a file cannot wait at all: without this
// bound a server that swallows every packet would hold the plugin, and every server it
// asks afterwards, until the whole survey is given up.
const DefaultConnectPatience = 10 * time.Second

// DefaultMaxBody is the most of one HTTP answer a plugin can read. strata reads metadata,
// never content, so an answer beyond this is a mistake or an attack.
const DefaultMaxBody = 64 << 20

// Host implements sdk.Host for one network.
type Host struct {
	opts   Options
	reach  Reach
	client *http.Client
	// unfollowing shares the client's connections and takes a redirect as the answer.
	unfollowing *http.Client
	// direct says that strata connects by itself, through no transport: only then can a
	// plugin send packets, which a transport for connections does not carry.
	direct bool
	// packetPace bounds how many packets the plugin sends, over all its sockets.
	packetPace PacketPace
}

// New returns the Host for a network. It fails if the manifest's Reach does not parse.
func New(opts Options) (*Host, error) {
	reach, err := NewReach(opts.Manifest)
	if err != nil {
		return nil, err
	}
	h := &Host{opts: opts, reach: reach}
	if h.opts.Now == nil {
		h.opts.Now = time.Now
	}
	if h.opts.Settings == nil {
		h.opts.Settings = func() sdk.Settings { return sdk.Settings{} }
	}
	if h.opts.MaxBody <= 0 {
		h.opts.MaxBody = DefaultMaxBody
	}
	if h.opts.Connect == nil {
		h.opts.Connect, h.direct = h.connectDirectly, true
		if h.opts.LookupTXT == nil {
			h.opts.LookupTXT = func(ctx context.Context, name string) ([]string, error) {
				// The dot at the end keeps the resolver from trying the name under the
				// domains this computer searches in: that would ask about another name.
				return net.DefaultResolver.LookupTXT(ctx, name+".")
			}
		}
	}
	if h.opts.ConnectPatience <= 0 {
		h.opts.ConnectPatience = DefaultConnectPatience
	}
	h.client = &http.Client{
		Transport: &http.Transport{
			Proxy:                 nil, // the environment must not route a plugin around the reach rules
			DialContext:           h.dialForHTTP,
			TLSClientConfig:       h.tlsConfig("", sdk.TLS),
			ForceAttemptHTTP2:     true,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("more than %d redirects", maxRedirects)
			}
			return nil
		},
	}
	h.unfollowing = &http.Client{
		Transport:     h.client.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return h, nil
}

const maxRedirects = 10

// Close releases idle connections.
func (h *Host) Close() {
	h.client.CloseIdleConnections()
}

// Settings implements sdk.Host.
func (h *Host) Settings() sdk.Settings { return h.opts.Settings() }

// Now implements sdk.Host.
func (h *Host) Now() time.Time { return h.opts.Now() }

// Wait implements sdk.Host: it waits on this computer's clock, which is the host's own
// wherever strata runs.
func (h *Host) Wait(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil || d <= 0 {
		return err
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Random implements sdk.Host with the operating system's source, which does not fail: a
// computer that cannot give random bytes ends the program instead of returning.
func (h *Host) Random(p []byte) { rand.Read(p) }

// errNoState is what a plugin gets where its host was given nowhere to keep anything.
var errNoState = errors.New("this strata keeps nothing for a plugin between calls")

// Load implements sdk.Host.
func (h *Host) Load(key string) ([]byte, error) {
	if h.opts.State == nil {
		return nil, errNoState
	}
	return h.opts.State.Load(key)
}

// Store implements sdk.Host.
func (h *Host) Store(key string, value []byte, until time.Time) error {
	if h.opts.State == nil {
		return errNoState
	}
	return h.opts.State.Store(key, value, until)
}

// Claim implements sdk.Host.
func (h *Host) Claim(key string, value []byte, until time.Time) (bool, error) {
	if h.opts.State == nil {
		return false, errNoState
	}
	return h.opts.State.Claim(key, value, until)
}

// LookupTXT implements sdk.Host. The reach rules decide which names may be asked about;
// the lookup is bounded like an attempt to connect.
func (h *Host) LookupTXT(ctx context.Context, name string) ([]string, error) {
	asked, _, err := h.reach.AdmitText(name)
	if err != nil {
		return nil, err
	}
	if h.opts.LookupTXT == nil {
		return nil, fmt.Errorf("%w: text records cannot be looked up through the transport strata is set to use", sdk.ErrUnreachable)
	}
	attempt, cancel := h.attempt(ctx)
	defer cancel()
	records, err := h.opts.LookupTXT(attempt, asked)
	var answer *net.DNSError
	switch {
	case err == nil:
		return records, nil
	case errors.As(err, &answer) && answer.IsNotFound:
		return nil, nil // the name does not exist, or has no text record: both are an answer
	}
	if late := h.outOfPatience(attempt, ctx, err, "the name service", "answer about "+asked); late != err {
		return nil, late
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, fmt.Errorf("%w: the text records of %s could not be looked up", sdk.ErrUnreachable, asked)
}

// attempt returns the context of one attempt to connect or to shake hands: the caller's,
// bounded by the host's own patience.
func (h *Host) attempt(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, h.opts.ConnectPatience)
}

// outOfPatience turns the end of an attempt into the error of a server that cannot be
// reached, if it was the host's patience that ended it and not the caller's own leaving.
// doing says what was not done in time, after the server's name: "answer", "finish ...".
func (h *Host) outOfPatience(attempt, caller context.Context, err error, peer, doing string) error {
	if err == nil || attempt.Err() == nil || caller.Err() != nil {
		return err
	}
	return fmt.Errorf("%w: %s did not %s within %s", sdk.ErrUnreachable, peer, doing, spell(h.opts.ConnectPatience))
}

// spell writes a patience for people: in whole seconds where it has any.
func spell(patience time.Duration) string {
	if patience >= time.Second {
		return fmt.Sprintf("%d seconds", patience/time.Second)
	}
	return patience.String()
}

// Late is the error of a request that was not over within the patience its plugin gave it
// (sdk.Request.Patience): a timeout to whoever asks the error, in words a person can
// read. The fake host of the test kit says it in the same words.
func Late(peer string, patience time.Duration) error { return &late{peer: peer, patience: patience} }

type late struct {
	peer     string
	patience time.Duration
}

func (e *late) Error() string {
	return fmt.Sprintf("%s did not finish its answer within %s", e.peer, spell(e.patience))
}
func (e *late) Timeout() bool { return true }
func (e *late) Unwrap() error { return context.DeadlineExceeded }

// connect checks the reach rules and opens the TCP connection, under the host's patience.
func (h *Host) connect(ctx context.Context, addr string) (net.Conn, string, error) {
	host, portText, err := net.SplitHostPort(addr)
	port, portErr := strconv.Atoi(portText)
	if err != nil || portErr != nil || host == "" {
		return nil, "", fmt.Errorf("%q is not an address like host:port", addr)
	}
	local, err := h.reach.Admit(h.opts.Settings(), host, port)
	if err != nil {
		return nil, "", err
	}
	attempt, cancel := h.attempt(ctx)
	defer cancel()
	c, err := h.opts.Connect(attempt, host, port, local)
	if err != nil {
		return nil, "", h.outOfPatience(attempt, ctx, err, host, fmt.Sprintf("answer on port %d", port))
	}
	return c, host, nil
}

// connectDirectly resolves the host and connects, refusing addresses on this computer or
// its local network unless local is set. The address that was checked is the address that
// is dialled, so a name cannot change its answer between the check and the connection.
func (h *Host) connectDirectly(ctx context.Context, host string, port int, local bool) (net.Conn, error) {
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		addrs, err = h.resolve(ctx, host)
		if err != nil || len(addrs) == 0 {
			return nil, fmt.Errorf("%w: the name %s was not found", sdk.ErrUnreachable, host)
		}
	}
	var lastErr error
	for _, ip := range addrs {
		if !local && !IsPublic(ip) {
			lastErr = h.reach.tooNear(host)
			continue
		}
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(port)).String())
		if err == nil {
			return c, nil
		}
		lastErr = fmt.Errorf("%w: %s did not answer on port %d (%v)", sdk.ErrUnreachable, host, port, dialReason(err))
	}
	return nil, lastErr
}

// resolve looks a host name up, with the resolver strata was given or the system's.
func (h *Host) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if h.opts.Resolve != nil {
		return h.opts.Resolve(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// dialReason shortens a dial error to its cause.
func dialReason(err error) string {
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		return op.Err.Error()
	}
	return err.Error()
}

// Dial implements sdk.Host.
func (h *Host) Dial(ctx context.Context, addr string, sec sdk.Security) (sdk.Conn, error) {
	if err := CheckSecurity(sec); err != nil {
		return nil, err
	}
	raw, host, err := h.connect(ctx, addr)
	if err != nil {
		return nil, err
	}
	c := &conn{Conn: raw, host: h, name: host}
	if sec.Mode != sdk.Plain {
		if err := c.StartTLS(ctx, sec); err != nil {
			raw.Close()
			return nil, err
		}
	}
	return c, nil
}

// conn is a plugin's connection. StartTLS swaps the inner connection, so it must not run
// while another goroutine reads or writes; the contract says so.
type conn struct {
	net.Conn
	host  *Host
	name  string           // the host that was dialled
	shown *sdk.Certificate // what the server showed when the connection was encrypted
}

// Certificate implements sdk.Conn.
func (c *conn) Certificate() (sdk.Certificate, bool) {
	if c.shown == nil {
		return sdk.Certificate{}, false
	}
	return *c.shown, true
}

// SetDeadline takes a moment on the host's clock, as the contract says, and waits that
// long on the computer's. The two clocks are the same in production and differ in tests.
func (c *conn) SetDeadline(t time.Time) error {
	if t.IsZero() {
		return c.Conn.SetDeadline(t)
	}
	return c.Conn.SetDeadline(time.Now().Add(t.Sub(c.host.opts.Now())))
}

func (c *conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	return n, c.inWords(err)
}

func (c *conn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	return n, c.inWords(err)
}

// inWords replaces the operating system's account of a missed deadline by one a person can
// read. It stays a timeout for whoever asks the error.
func (c *conn) inWords(err error) error {
	var timeout net.Error
	if err != nil && errors.As(err, &timeout) && timeout.Timeout() {
		return &silence{peer: c.name}
	}
	return err
}

// silence is the error of a peer that did not answer before the deadline.
type silence struct{ peer string }

func (e *silence) Error() string   { return e.peer + " did not answer in time" }
func (e *silence) Timeout() bool   { return true }
func (e *silence) Temporary() bool { return true }
func (e *silence) Unwrap() error   { return os.ErrDeadlineExceeded }

func (c *conn) StartTLS(ctx context.Context, sec sdk.Security) error {
	if sec.Mode == sdk.Plain {
		return errors.New("StartTLS needs a mode that encrypts, not \"plain\"")
	}
	if err := CheckSecurity(sec); err != nil {
		return err
	}
	if _, already := c.Conn.(*tls.Conn); already {
		return errors.New("the connection is already encrypted")
	}
	name := sec.ServerName
	if name == "" {
		name = c.name
	}
	secured := tls.Client(c.Conn, c.host.tlsConfig(name, sec.Mode))
	attempt, cancel := c.host.attempt(ctx)
	defer cancel()
	if err := secured.HandshakeContext(attempt); err != nil {
		if attempt.Err() != nil {
			return c.host.outOfPatience(attempt, ctx, err, name, "finish the handshake of an encrypted connection")
		}
		return fmt.Errorf("%w: no trusted encrypted connection with %s (%v)", sdk.ErrUnreachable, name, err)
	}
	shown, err := c.host.judge(secured.ConnectionState().PeerCertificates, name, sec)
	if err != nil {
		return fmt.Errorf("%w: no trusted encrypted connection with %s (%v)", sdk.ErrUnreachable, name, err)
	}
	c.Conn, c.shown = secured, &shown
	return nil
}

func (h *Host) dialForHTTP(ctx context.Context, network, addr string) (net.Conn, error) {
	c, _, err := h.connect(ctx, addr)
	return c, err
}

// Fetch implements sdk.Host.
func (h *Host) Fetch(ctx context.Context, req sdk.Request) (*sdk.Response, error) {
	u, err := url.Parse(req.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("%q is not an http or https address", req.URL)
	}
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if len(req.Body) > 0 {
		body = strings.NewReader(string(req.Body))
	}
	// The request's own patience bounds it to the end of its body; the caller's context
	// still ends it earlier.
	bound, release := ctx, context.CancelFunc(func() {})
	if req.Patience > 0 {
		bound, release = context.WithTimeout(ctx, req.Patience)
	}
	late := func() bool { return bound.Err() == context.DeadlineExceeded && ctx.Err() == nil }
	r, err := http.NewRequestWithContext(bound, method, u.String(), body)
	if err != nil {
		release()
		return nil, fmt.Errorf("the request to %s could not be made: %v", u.Host, err)
	}
	for name, value := range req.Header {
		r.Header.Set(name, value)
	}
	if r.Header.Get("User-Agent") == "" {
		r.Header.Set("User-Agent", h.opts.UserAgent)
	}
	client := h.client
	if req.NoRedirect {
		client = h.unfollowing
	}
	res, err := client.Do(r)
	if err != nil {
		defer release()
		if late() {
			return nil, Late(u.Host, req.Patience)
		}
		return nil, fetchError(u.Host, err)
	}
	header := sdk.Header{}
	for name, values := range res.Header {
		header[strings.ToLower(name)] = values
	}
	return &sdk.Response{
		Status: res.StatusCode,
		Header: header,
		URL:    res.Request.URL.String(),
		Body: &boundBody{cappedBody: cappedBody{body: res.Body, left: h.opts.MaxBody, limit: h.opts.MaxBody},
			late: late, release: release, ran: Late(u.Host, req.Patience)},
	}, nil
}

// boundBody is a body under the patience of its request: a read that fails because that
// patience ran out says so, and closing the body gives the bound back.
type boundBody struct {
	cappedBody
	late    func() bool
	release context.CancelFunc
	ran     error // what a read fails with once the patience has run out
}

func (b *boundBody) Read(p []byte) (int, error) {
	n, err := b.cappedBody.Read(p)
	if err != nil && err != io.EOF && b.late() {
		err = b.ran
	}
	return n, err
}

func (b *boundBody) Close() error {
	b.release()
	return b.cappedBody.Close()
}

// fetchError keeps the class of what went wrong underneath an HTTP request.
func fetchError(host string, err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	switch {
	case errors.Is(err, errForbidden), errors.Is(err, sdk.ErrUnreachable),
		errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return err
	default:
		return fmt.Errorf("%w: %s (%v)", sdk.ErrUnreachable, host, err)
	}
}

// cappedBody stops a plugin from reading an endless answer.
type cappedBody struct {
	body        io.ReadCloser
	left, limit int64
}

func (b *cappedBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		// Reading one more byte tells a body that ends exactly at the cap from one that goes on.
		var one [1]byte
		if n, _ := b.body.Read(one[:]); n > 0 {
			return 0, fmt.Errorf("the answer is larger than the %d bytes strata reads", b.limit)
		}
		return 0, io.EOF
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.body.Read(p)
	b.left -= int64(n)
	return n, err
}

func (b *cappedBody) Close() error { return b.body.Close() }
