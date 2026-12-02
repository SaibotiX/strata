package host

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// A plugin's packets (sdk.Host.Packets) are decided here as its connections are: whom it
// may send to by the reach rules, and whom it hears by whom it sent to. A socket of the
// operating system takes a packet from anybody; what reaches the plugin is only what
// came from an address it wrote to itself, so that no plugin can make strata a member of
// a network that others ask.

// The most packets one plugin sends, over all its sockets: PacketBurst at once, and from
// then on PacketsPerSecond. A plugin that is faster waits for its turn in Send. A file
// anyone wrote may be allowed every address on the internet, and a packet needs nobody's
// consent to arrive: unbounded, such a file could flood whom it likes. A walk through a
// table of nodes asks a few at a time and waits for their answers, far below this.
const (
	PacketsPerSecond = 100
	PacketBurst      = 100
)

// PacketPace lets so many packets through in a second. The real host keeps it by the
// computer's own clock, since what it bounds is real traffic; the fake host of the test
// kit keeps the same pace by the clock its test moves. The zero value is ready.
type PacketPace struct {
	mu sync.Mutex
	// due is when the packet after the next burst may leave: each packet moves it on by
	// one interval, and it never lies further back than a burst.
	due time.Time
}

// Turn counts a packet that is to leave at now and says how long it must wait for its
// turn first; nothing, or less, is no wait.
func (p *PacketPace) Turn(now time.Time) time.Duration {
	const interval = time.Second / PacketsPerSecond
	p.mu.Lock()
	defer p.mu.Unlock()
	if earliest := now.Add(-PacketBurst * interval); p.due.Before(earliest) {
		p.due = earliest
	}
	p.due = p.due.Add(interval)
	return p.due.Sub(now)
}

// errNoPackets is what a plugin gets where strata reaches the world through a transport
// that carries connections alone.
var errNoPackets = fmt.Errorf("%w: single packets (UDP) cannot be sent through the transport strata is set to use", sdk.ErrUnreachable)

// Packets implements sdk.Host. The socket is bound to no address of its own choosing: the
// operating system gives it a port, for IPv4 and IPv6 alike where the computer has both.
func (h *Host) Packets() (sdk.PacketConn, error) {
	if !h.direct {
		return nil, errNoPackets
	}
	socket, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, fmt.Errorf("%w: this computer opened no socket for packets (%v)", sdk.ErrUnreachable, dialReason(err))
	}
	return &packets{host: h, socket: socket, heard: map[netip.AddrPort]bool{}, named: map[string]netip.Addr{}}, nil
}

// packets is a plugin's socket.
type packets struct {
	host   *Host
	socket *net.UDPConn

	mu    sync.Mutex
	heard map[netip.AddrPort]bool // everybody a packet was sent to: only they are heard
	named map[string]netip.Addr   // host name -> the address its packets go to
	room  []byte                  // where a packet lies until it is known who sent it
}

// Send implements sdk.PacketConn.
func (c *packets) Send(ctx context.Context, addr string, p []byte) error {
	if len(p) > sdk.PacketLimit {
		return fmt.Errorf("a packet holds at most %d bytes, not %d", sdk.PacketLimit, len(p))
	}
	name, portText, err := net.SplitHostPort(addr)
	port, portErr := strconv.Atoi(portText)
	if err != nil || portErr != nil || name == "" || port < 1 || port > 65535 {
		return fmt.Errorf("%q is not an address like host:port", addr)
	}
	local, err := c.host.reach.AdmitPackets(c.host.opts.Settings(), name, port)
	if err != nil {
		return err
	}
	ip, err := c.address(ctx, name, local)
	if err != nil {
		return err
	}
	if wait := c.host.packetPace.Turn(time.Now()); wait > 0 {
		if err := c.host.Wait(ctx, wait); err != nil {
			return err
		}
	}
	to := netip.AddrPortFrom(ip, uint16(port))
	// Whoever is written to is heard from before the packet leaves: an answer can come
	// back faster than this goroutine goes on.
	c.mu.Lock()
	c.heard[to] = true
	c.mu.Unlock()
	if _, err := c.socket.WriteToUDPAddrPort(p, to); err != nil {
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		return fmt.Errorf("%w: no packet could be sent to %s (%v)", sdk.ErrUnreachable, name, dialReason(err))
	}
	return nil
}

// Destination implements sdk.PacketConn.
func (c *packets) Destination(addr string) string {
	name, portText, err := net.SplitHostPort(addr)
	port, portErr := strconv.Atoi(portText)
	if err != nil || portErr != nil || port < 1 || port > 65535 {
		return ""
	}
	ip, err := netip.ParseAddr(name)
	if err != nil {
		c.mu.Lock()
		known, sent := c.named[name]
		c.mu.Unlock()
		if !sent {
			return ""
		}
		ip = known
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)).String()
}

// address returns where the packets to a host go. An address is taken as written. A name
// is looked up once for the socket, and the first address that may be reached is kept:
// the address that was checked is the one every packet goes to, and the one that is
// heard.
func (c *packets) address(ctx context.Context, name string, local bool) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(name); err == nil {
		// Admit refused an address written as one that is not out on the internet.
		return ip.Unmap(), nil
	}
	c.mu.Lock()
	known, ok := c.named[name]
	c.mu.Unlock()
	if ok {
		return known, nil
	}
	attempt, cancel := c.host.attempt(ctx)
	defer cancel()
	found, err := c.host.resolve(attempt, name)
	switch {
	case ctx.Err() != nil:
		return netip.Addr{}, ctx.Err()
	case attempt.Err() != nil:
		return netip.Addr{}, c.host.outOfPatience(attempt, ctx, attempt.Err(), "the name service", "answer about "+name)
	case err != nil || len(found) == 0:
		return netip.Addr{}, fmt.Errorf("%w: the name %s was not found", sdk.ErrUnreachable, name)
	}
	for _, ip := range found {
		if ip = ip.Unmap(); local || IsPublic(ip) {
			c.mu.Lock()
			c.named[name] = ip
			c.mu.Unlock()
			return ip, nil
		}
	}
	return netip.Addr{}, c.host.reach.tooNear(name)
}

// Receive implements sdk.PacketConn. A packet is read into room of the socket's own and
// reaches the plugin's buffer only once its sender is known to be one that was written
// to: of a stranger's packet the plugin sees not a byte.
func (c *packets) Receive(p []byte) (int, string, error) {
	c.mu.Lock()
	if c.room == nil {
		c.room = make([]byte, sdk.PacketRoom)
	}
	room := c.room
	c.mu.Unlock()
	for {
		n, sender, err := c.socket.ReadFromUDPAddrPort(room)
		if err != nil {
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() {
				return 0, "", &unanswered{}
			}
			return 0, "", err
		}
		from := netip.AddrPortFrom(sender.Addr().Unmap(), sender.Port())
		c.mu.Lock()
		wanted := c.heard[from]
		c.mu.Unlock()
		if wanted {
			return copy(p, room[:n]), from.String(), nil
		}
	}
}

// unanswered is the error of a socket on which no packet came before the deadline.
type unanswered struct{}

func (e *unanswered) Error() string   { return "no answer came in time" }
func (e *unanswered) Timeout() bool   { return true }
func (e *unanswered) Temporary() bool { return true }
func (e *unanswered) Unwrap() error   { return os.ErrDeadlineExceeded }

// NoAnswer is the error of a Receive whose deadline passed, for the fake host of the test
// kit, which says it in the same words.
func NoAnswer() error { return &unanswered{} }

// SetDeadline implements sdk.PacketConn: a moment on the host's clock, waited out on the
// computer's, as a connection's is.
func (c *packets) SetDeadline(t time.Time) error {
	if t.IsZero() {
		return c.socket.SetReadDeadline(t)
	}
	return c.socket.SetReadDeadline(time.Now().Add(t.Sub(c.host.opts.Now())))
}

// Close implements sdk.PacketConn.
func (c *packets) Close() error { return c.socket.Close() }
