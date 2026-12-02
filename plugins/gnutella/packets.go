package gnutella

// The one socket of a call, and the questions that are open on it.
//
// Everything strata sends by packet is a question with an id of its own, to one address,
// with a moment from which its answer is overdue. One goroutine sends and receives: it
// sets the deadline of Receive to the nearest of those moments, and when it passes, the
// questions that are overdue are given up. That deadline is the only clock. A packet is
// an answer only if it echoes the id of a question that is open and comes from the
// address that question was sent to; everything else is dropped without a word and is no
// failure: a host that was written to may write more than its answer.

import (
	"context"
	"net/netip"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// question is one packet that waits for its answer.
type question struct {
	id messageID
	to string // "host:port", as it was written to
	// from is the address the answer must come from, as net/netip writes it. For a row
	// that is written by name it is where the socket's packets to that name go, which the
	// socket knows once the packet has left (PacketConn.Destination).
	from    string
	overdue time.Time
	about   any // what the asker wants to know again when the answer comes
}

// socket is the socket of one call.
type socket struct {
	host sdk.Host
	conn sdk.PacketConn
	open map[messageID]*question
	room []byte
	// refused counts addresses the host would not write to: not out on the internet, or
	// no address at all. That is such an address's end and nobody's failure.
	refused int
	// strange counts packets that answered nothing strata asked.
	strange int
}

func newSocket(h sdk.Host) (*socket, error) {
	conn, err := h.Packets()
	if err != nil {
		return nil, err
	}
	return &socket{host: h, conn: conn, open: map[messageID]*question{}, room: make([]byte, sdk.PacketRoom)}, nil
}

func (s *socket) close() { s.conn.Close() }

// ask sends a question and waits for its answer for at most wait. It returns false where
// the packet did not leave.
func (s *socket) ask(ctx context.Context, q *question, packet []byte, wait time.Duration) bool {
	if err := s.conn.Send(ctx, q.to, packet); err != nil {
		s.refused++
		return false
	}
	q.from = s.led(q.to)
	q.overdue = s.host.Now().Add(wait)
	s.open[q.id] = q
	return true
}

// led says where the packets to an address or a name go, as net/netip writes an address
// with its port: for a name, once a packet to it has left. It is "" where nothing says.
func (s *socket) led(to string) string {
	if ap, err := netip.ParseAddrPort(s.conn.Destination(to)); err == nil {
		return ap.String()
	}
	return ""
}

// next returns the next answer with the question it answers, or the questions whose
// answer is overdue. With no question open it returns nothing at all. An error is the
// socket's own, and ends everything that waits.
func (s *socket) next(ctx context.Context) (answered *question, packet []byte, from string, overdue []*question, err error) {
	for len(s.open) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, nil, "", nil, err
		}
		var nearest time.Time
		for _, q := range s.open {
			if nearest.IsZero() || q.overdue.Before(nearest) {
				nearest = q.overdue
			}
		}
		if err := s.conn.SetDeadline(nearest); err != nil {
			return nil, nil, "", nil, err
		}
		n, sender, err := s.conn.Receive(s.room)
		if err != nil {
			if sdk.ReasonOf(err) != sdk.ReasonTimeout {
				return nil, nil, "", nil, err
			}
			now := s.host.Now()
			for id, q := range s.open {
				if !q.overdue.After(now) {
					overdue = append(overdue, q)
					delete(s.open, id)
				}
			}
			if len(overdue) > 0 {
				return nil, nil, "", overdue, nil
			}
			continue
		}
		head, ok := readHeader(s.room[:n])
		q := s.open[head.id]
		if !ok || q == nil || (q.from != "" && q.from != sender) {
			s.strange++
			continue
		}
		delete(s.open, head.id)
		return q, s.room[:n], sender, nil, nil
	}
	return nil, nil, "", nil, nil
}
