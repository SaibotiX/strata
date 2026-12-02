package sdk

import (
	"context"
	"io"
	"strings"
	"time"
)

// SecurityMode says how a connection is protected.
type SecurityMode string

// PinLength is how many characters a pin and a fingerprint have: a SHA-256 in hex.
const PinLength = 64

const (
	// Plain is an unencrypted connection. It can be upgraded with Conn.StartTLS.
	Plain SecurityMode = "plain"
	// TLS encrypts and verifies the server's certificate against the public authorities.
	TLS SecurityMode = "tls"
	// Pinned encrypts and takes one certificate only: the one Security.Pin names. Nobody
	// is asked about it, and neither the name in it nor its dates count: the pin is the
	// word of whoever gave it. For a server whose address states its certificate, as a
	// hub's does (adcs://host:port/?kp=SHA256/...). The pin may also name an authority of
	// the server's own: then the certificate must be signed by it, in a chain the server
	// shows, and hold today.
	Pinned SecurityMode = "pinned"
	// Unverified encrypts and takes whatever certificate the server shows. That the far
	// end holds the certificate's key is proven; whose certificate it is, nobody says.
	// For networks whose servers make their own certificates. A plugin that opens such a
	// connection decides before it sends anything, from what Conn.Certificate tells:
	// FirstUse does that for it, and is the way to use this mode.
	Unverified SecurityMode = "unverified"
)

// Security is how a connection is protected. It is a structure so that further modes can
// join without changing Dial.
type Security struct {
	Mode SecurityMode `json:"mode"`
	// ServerName is the name the server is asked for when the connection is encrypted,
	// and with TLS the name its certificate must be valid for; empty means the host that
	// was dialled.
	ServerName string `json:"server_name,omitempty"`
	// Pin is, with Pinned, the fingerprint of the one certificate that is taken: its
	// SHA-256 in lower-case hex, as Certificate.Fingerprint writes it.
	Pin string `json:"pin,omitempty"`
}

// Certificate is what a server showed of itself when a connection was encrypted.
type Certificate struct {
	// Fingerprint is the SHA-256 of the certificate as the server sent it, in lower-case
	// hex. It is what a pin names: the "kp" of a hub's address holds it in base32.
	Fingerprint string `json:"fingerprint"`
	// NotAfter is the moment from which on the certificate, by its own word, no longer
	// holds.
	NotAfter time.Time `json:"not_after"`
	// Vouched says that the public authorities vouch for the certificate under the
	// server's name today: the mode TLS would have taken it.
	Vouched bool `json:"vouched,omitempty"`
}

// Conn is a connection opened by the Host.
type Conn interface {
	io.ReadWriteCloser
	// SetDeadline bounds every later Read and Write; the zero time removes the bound.
	// The deadline is a moment on the Host's clock: set it as Host.Now() plus the
	// patience the peer deserves. The Host turns it into its own real waiting, so the
	// same code works where the plugin has no clock of its own.
	SetDeadline(t time.Time) error
	// StartTLS upgrades the connection in place, for protocols that negotiate TLS inside
	// the conversation (NNTP STARTTLS, FTP AUTH TLS). The caller must discard anything it
	// buffered before the upgrade. The Host bounds the handshake, as it bounds Dial.
	StartTLS(ctx context.Context, sec Security) error
	// Certificate tells which certificate the server showed when the connection was
	// encrypted, by Dial or by StartTLS, and false for a connection that is not.
	Certificate() (Certificate, bool)
}

// PacketLimit is the most bytes one packet holds that a plugin sends (PacketConn.Send):
// what fits into one frame of the networks the internet is made of, so that a packet is
// never cut into pieces on its way. A packet that arrives can be longer: give Receive room
// for PacketRoom bytes and nothing is cut off.
const (
	PacketLimit = 1472
	PacketRoom  = 65535
)

// PacketConn is a socket for single packets (UDP), opened by the Host (Host.Packets). One
// goroutine may receive while others send. It is closed before the call that opened it
// returns.
type PacketConn interface {
	// Send sends p as one packet to addr, "host:port". The manifest's Reach must list the
	// destination under "udp:"; an address that is not out on the internet is refused as
	// Dial refuses it. Written as an address, as a network's own lists of nodes write
	// their members, the host is contacted as it stands. A name is looked up once for the
	// socket, under the Host's own bound, and every packet to it goes to the address that
	// was found first.
	//
	// A packet that was sent has not arrived: nil says only that it left. Nothing comes
	// back for a packet nobody takes; the answer, if one comes, is read with Receive. p
	// holds at most PacketLimit bytes. The Host lets a plugin send only so many packets in
	// a second, and Send waits for its turn where the plugin is faster: until ctx ends at
	// the latest.
	//
	// The class of a failure says whose it is. A destination the Host refuses, because the
	// manifest does not list it or it is not out on the internet, fails plainly
	// (ReasonFailed): that address is not written to, and the next one may be. A name that
	// is not found, and a packet this computer could not send at all, fail as unreachable
	// (ReasonUnreachable): there the way out is missing, for this destination or for all.
	Send(ctx context.Context, addr string, p []byte) error
	// Destination says where this socket's packets to addr, "host:port", go: "ip:port" as
	// Receive writes a sender, so that an answer can be held against whom it was asked of
	// where the protocol echoes nothing. For a destination written as an address that is
	// the address itself. For a name it is the address the name was found at, once a
	// packet was sent to it; before that, and for text that is no "host:port", it is "".
	Destination(addr string) string
	// Receive waits for the next packet from an address this socket has sent to, copies it
	// into p and says who sent it: "ip:port", written as net/netip writes an address with
	// its port, so that the same address is the same text wherever it comes from. A packet
	// from anybody else is dropped unseen: so is one from the right host and another port.
	// A packet longer than p is cut to p, as the rest of it is lost.
	//
	// When the deadline passes first, Receive fails as out of time (ReasonOf says
	// ReasonTimeout), and the socket can be used on: set the next deadline and receive
	// again. It is the one clock a plugin has while it waits for answers.
	Receive(p []byte) (n int, from string, err error)
	// SetDeadline bounds every later Receive; the zero time removes the bound. Like
	// Conn.SetDeadline it takes a moment on the Host's clock.
	SetDeadline(t time.Time) error
	// Close gives the socket back. A Receive that waits fails.
	Close() error
}

// Request is one HTTP request.
type Request struct {
	Method string            `json:"method,omitempty"` // empty means GET
	URL    string            `json:"url"`
	Header map[string]string `json:"header,omitempty"`
	Body   []byte            `json:"body,omitempty"`
	// NoRedirect makes a redirect the answer: the Response then carries the server's 3xx
	// status and its header fields, Location among them, and nobody else is contacted.
	// For a server whose redirect says something itself (a digest, a mirror, the address
	// of a store the manifest cannot name), or one whose redirects must not be followed.
	NoRedirect bool `json:"no_redirect,omitempty"`
	// Patience bounds the whole request: from the first attempt to connect to the last
	// byte of the body the plugin reads. Once it has passed, Fetch, or the read of the
	// body that is under way, fails as a server does that ran out of time. 0 gives the
	// request the time its question has. It is the bound that holds linked and as a file
	// alike: a context's timeout does not, since in a file it passes at once and a file's
	// Fetch does not heed its context.
	Patience time.Duration `json:"patience,omitempty"`
}

// Response is the answer to a Request. The caller closes Body.
type Response struct {
	Status int
	Header Header
	// URL is where the answer came from: after redirects, unless the request forbade them.
	URL  string
	Body io.ReadCloser
}

// Header holds response header fields; the keys are lower case.
type Header map[string][]string

// Get returns the first value of a field, or "". The key may be given in any case.
func (h Header) Get(key string) string {
	if values := h[strings.ToLower(key)]; len(values) > 0 {
		return values[0]
	}
	return ""
}
