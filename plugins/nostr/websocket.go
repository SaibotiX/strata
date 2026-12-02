package nostr

// WebSocket as a client speaks it (RFC 6455), over a connection of the host: the opening
// handshake, frames in both directions, the closing handshake. No extension and no
// subprotocol is offered, so a relay that answers with one has broken the handshake.
//
// A relay is not trusted to keep to the RFC. A frame's length field is never believed with
// memory: what is kept of a message has a limit, what a conversation may send in all has
// one, and every stage has a deadline on the host's clock.
//
// Random bytes are the host's: sixteen for the key of the handshake, four for the mask of
// every frame sent, a pong and the closing frame too. The goroutine that writes is the one
// that draws, in the order it writes, so a test knows every byte.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// The opcodes of RFC 6455 section 5.2.
const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

const (
	// handshakePatience is what a relay gets to answer the opening handshake, once the
	// connection stands.
	handshakePatience = 8 * time.Second
	// leavePatience is what a relay gets to answer the closing frame before strata hangs up.
	leavePatience = 2 * time.Second

	headLine  = 16 << 10 // the longest line read of the handshake's answer
	headLines = 100      // and the most lines

	// messageLimit is the most kept of one message. NIP-11 documents state 128 KiB to 1 MiB
	// as the longest message a relay takes; a file-metadata event is about one.
	messageLimit = 256 << 10
	// readLimit is the most a relay may send in one conversation, frame heads included.
	readLimit = 8 << 20
	// pingLimit is how many pings of one conversation get a pong.
	pingLimit = 16

	controlLimit = 125  // the longest payload of a control frame (section 5.5)
	normal       = 1000 // the status code of an ordinary closure (section 7.4.1)
	tryLater     = 1013 // "Try Again Later" in the registry of close codes
)

// accepting is the text a server appends to the key before hashing it (section 1.3).
const accepting = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// socket is one WebSocket connection. It is used by one goroutine.
type socket struct {
	host   sdk.Host
	name   string // what people call the relay
	conn   sdk.Conn
	r      *bufio.Reader
	left   int64       // bytes the relay may still send
	pings  int         // pings answered
	going  bool        // strata sent its closing frame: nothing is answered any more
	unhook func() bool // stops watching for the caller's cancellation
}

// closure is the error of a relay that sent a closing frame.
type closure struct {
	name   string
	code   int // 0 when the frame carried none
	reason string
}

func (c *closure) Error() string {
	said := c.name + " ended the connection"
	if c.code != 0 {
		said += " (code " + strconv.Itoa(c.code)
		if c.reason != "" {
			said += ", " + strconv.Quote(c.reason)
		}
		said += ")"
	}
	return said
}

// connect opens a connection to a relay and shakes hands. Connecting has no connection yet
// to set a deadline on: the caller's context bounds it, and the host.
func (n *network) connect(ctx context.Context, out sdk.Sink, r relay) (*socket, error) {
	if wait := n.paused(out, r.host); wait > 0 {
		sdk.Tracef(out, "%s is not asked: it wanted to be left alone, for another %s.", r.host, wait)
		return nil, sdk.Busy(wait, "%s asked to be left alone for another %s", r.host, wait)
	}
	mode, how := sdk.TLS, "encrypted"
	if !r.secure {
		mode, how = sdk.Plain, "not encrypted"
	}
	sdk.Tracef(out, "> connect to %s (%s)", r.address, how)
	conn, err := n.host.Dial(ctx, r.dial, sdk.Security{Mode: mode})
	if err != nil {
		sdk.Tracef(out, "< %s: no connection (%v)", r.host, err)
		return nil, err
	}
	s := &socket{host: n.host, name: r.host, conn: conn, r: bufio.NewReaderSize(conn, headLine), left: readLimit}
	// Closing the connection the moment the caller gives up ends a read that waits.
	s.unhook = context.AfterFunc(ctx, func() {
		defer contain(out, r.row.ID)
		conn.Close()
	})
	if err := s.shake(r); err != nil {
		traceFailure(out, r.host, err)
		s.hangUp()
		n.note(out, r.host, err)
		return nil, err
	}
	sdk.Tracef(out, "< %s: 101, it speaks WebSocket", r.host)
	return s, nil
}

// traceFailure shows in the conversation why a relay could not be asked. Most failures name
// the relay in their own words; one that does not is put under its name.
func traceFailure(out sdk.Sink, host string, err error) {
	said := err.Error()
	if !strings.HasPrefix(said, host+" ") {
		said = host + ": " + said
	}
	sdk.Tracef(out, "< %s", said)
}

// shake performs the opening handshake (section 4.1): an HTTP request to upgrade, whose
// answer must be 101 with the key hashed back.
func (s *socket) shake(r relay) error {
	if err := s.conn.SetDeadline(s.host.Now().Add(handshakePatience)); err != nil {
		return err
	}
	var nonce [16]byte
	s.host.Random(nonce[:])
	key := base64.StdEncoding.EncodeToString(nonce[:])
	request := "GET " + r.target + " HTTP/1.1\r\n" +
		"Host: " + r.host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"User-Agent: strata\r\n" +
		"\r\n"
	if _, err := io.WriteString(s.conn, request); err != nil {
		return s.broke(err)
	}
	status, header, err := s.head()
	if err != nil {
		return err
	}
	if status != 101 {
		return s.refusal(status, header)
	}
	sum := sha1.Sum([]byte(key + accepting))
	switch {
	case !strings.EqualFold(strings.TrimSpace(header["upgrade"]), "websocket") || !hasToken(header["connection"], "upgrade"):
		return s.wrong("it answered 101 without switching to WebSocket")
	case strings.TrimSpace(header["sec-websocket-accept"]) != base64.StdEncoding.EncodeToString(sum[:]):
		return s.wrong("its answer does not fit the key strata sent, so it is not the answer to this request")
	case strings.TrimSpace(header["sec-websocket-extensions"]) != "":
		return s.wrong("it switched on an extension strata did not ask for")
	case strings.TrimSpace(header["sec-websocket-protocol"]) != "":
		return s.wrong("it chose a subprotocol strata did not offer")
	}
	return nil
}

// head reads the status line and the header fields of the handshake's answer; the field
// names are in lower case, the values of a repeated field joined by commas.
func (s *socket) head() (status int, header map[string]string, err error) {
	header = map[string]string{}
	for n := 0; ; n++ {
		line, err := s.r.ReadSlice('\n')
		s.left -= int64(len(line))
		switch {
		case errors.Is(err, bufio.ErrBufferFull) || n > headLines || s.left < 0:
			return 0, nil, s.wrong("its answer to the handshake is longer than any web server's")
		case err != nil:
			return 0, nil, s.broke(err)
		}
		text := strings.TrimRight(string(line), "\r\n")
		if n == 0 {
			// "HTTP/1.1 101 Switching Protocols"
			version, rest, _ := strings.Cut(text, " ")
			code, _, _ := strings.Cut(rest, " ")
			status, err = strconv.Atoi(code)
			if !strings.HasPrefix(version, "HTTP/1.") || len(code) != 3 || err != nil {
				return 0, nil, s.wrong("it does not answer like a web server, so no relay speaks at this address")
			}
			continue
		}
		if text == "" {
			return status, header, nil
		}
		name, value, ok := strings.Cut(text, ":")
		if !ok {
			return 0, nil, s.wrong("its answer to the handshake has a line that is no header field")
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if before, repeated := header[name]; repeated {
			value = before + "," + value
		}
		header[name] = strings.TrimSpace(value)
	}
}

// hasToken reports whether a header field lists a token, as "Connection: keep-alive, Upgrade".
func hasToken(field, token string) bool {
	for _, part := range strings.Split(field, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// meanings says in plain words what a relay means by a status that is no handshake.
var meanings = map[int]string{
	200: "it answers like a web site and does not switch to WebSocket: no relay speaks at this address",
	400: "it did not understand the handshake",
	401: "it wants a login before the handshake, which strata does not give",
	402: "it wants to be paid before it answers",
	403: "it refuses to let strata in",
	404: "no relay speaks at this address",
	426: "it wants another version of WebSocket than strata speaks",
	429: "too many connections",
	500: "it broke while answering",
	502: "the server behind it did not answer",
	503: "it is overloaded, being maintained, or turns this caller away",
	504: "the server behind it took too long",
}

// refusal turns a status other than 101 into the error to report. The body is never read.
func (s *socket) refusal(status int, header map[string]string) error {
	said := strconv.Itoa(status)
	switch meaning := meanings[status]; {
	case meaning != "":
		said += ", " + meaning
	case status >= 300 && status < 400:
		said += ", it sends callers on to another address, where strata does not follow: if the relay has moved, change its address"
	}
	switch {
	case status == 429 || (status == 503 && header["retry-after"] != ""):
		wait := retryAfter(header["retry-after"], s.host.Now())
		if wait > 0 {
			said += "; it wants to be left alone for " + wait.String()
		}
		return sdk.Busy(wait, "%s answered the handshake with %s", s.name, said)
	}
	return fmt.Errorf("%s answered the handshake with %s", s.name, said)
}

// send writes one frame, whole (FIN set) and masked with four bytes drawn for it: "A
// client MUST mask all frames that it sends to the server" (section 5.1).
func (s *socket) send(op byte, payload []byte) error {
	var mask [4]byte
	s.host.Random(mask[:])
	frame := make([]byte, 0, len(payload)+14)
	frame = append(frame, 0x80|op)
	switch n := len(payload); {
	case n <= controlLimit:
		frame = append(frame, 0x80|byte(n))
	case n < 1<<16:
		frame = append(frame, 0x80|126, byte(n>>8), byte(n))
	default:
		frame = binary.BigEndian.AppendUint64(append(frame, 0x80|127), uint64(n))
	}
	frame = append(frame, mask[:]...)
	for i, b := range payload {
		frame = append(frame, b^mask[i%4])
	}
	if _, err := s.conn.Write(frame); err != nil {
		return s.broke(err)
	}
	return nil
}

// frame is the head of a frame the relay sent.
type frame struct {
	fin  bool
	op   byte
	size int64
}

// next reads the head of the next frame and refuses what a server may not send.
func (s *socket) next() (frame, error) {
	var b [8]byte
	if err := s.read(b[:2]); err != nil {
		return frame{}, err
	}
	f := frame{fin: b[0]&0x80 != 0, op: b[0] & 0x0f, size: int64(b[1] & 0x7f)}
	switch {
	case b[0]&0x70 != 0:
		return frame{}, s.wrong("it sent a frame of an extension strata did not ask for")
	case b[1]&0x80 != 0:
		return frame{}, s.wrong("it sent a masked frame, which a server must not")
	}
	switch f.op {
	case opContinuation, opText, opBinary:
	case opClose, opPing, opPong:
		if !f.fin || f.size > controlLimit {
			return frame{}, s.wrong("it sent a control frame that is too long or in pieces")
		}
	default:
		return frame{}, s.wrong("it sent a frame of a kind WebSocket does not have")
	}
	switch f.size {
	case 126:
		if err := s.read(b[:2]); err != nil {
			return frame{}, err
		}
		f.size = int64(binary.BigEndian.Uint16(b[:2]))
	case 127:
		if err := s.read(b[:8]); err != nil {
			return frame{}, err
		}
		if b[0]&0x80 != 0 {
			return frame{}, s.wrong("it sent a frame with a length no frame can have")
		}
		f.size = int64(binary.BigEndian.Uint64(b[:8]))
	}
	if f.size > s.left {
		return frame{}, s.tooMuch()
	}
	s.left -= f.size
	return f, nil
}

// read fills p from the connection, within what the relay may still send.
func (s *socket) read(p []byte) error {
	if s.left -= int64(len(p)); s.left < 0 {
		return s.tooMuch()
	}
	if _, err := io.ReadFull(s.r, p); err != nil {
		return s.broke(err)
	}
	return nil
}

// message returns the next text message, put together from its fragments. On the way it
// answers pings and a closing frame; a relay's closing frame ends the conversation with a
// *closure. Of a message longer than messageLimit the rest is read and dropped, and long
// says so; a binary message, which Nostr does not have, comes back as long too.
func (s *socket) message() (text []byte, long bool, err error) {
	var kept bytes.Buffer
	open := false // a message has begun and not ended
	for {
		f, err := s.next()
		if err != nil {
			return nil, false, err
		}
		switch f.op {
		case opPing, opPong, opClose:
			payload := make([]byte, f.size) // at most controlLimit
			if _, err := io.ReadFull(s.r, payload); err != nil {
				return nil, false, s.broke(err)
			}
			if err := s.control(f.op, payload); err != nil {
				return nil, false, err
			}
			continue
		case opContinuation:
			if !open {
				return nil, false, s.wrong("it continued a message it had not begun")
			}
		default:
			if open {
				return nil, false, s.wrong("it began a message inside another")
			}
			open, long = true, f.op == opBinary
		}
		// The length is the relay's word: what arrives is copied, never what is announced.
		keep := min(f.size, int64(messageLimit-kept.Len()))
		if _, err := io.CopyN(&kept, s.r, keep); err != nil {
			return nil, false, s.broke(err)
		}
		if f.size > keep {
			long = true
			if _, err := io.CopyN(io.Discard, s.r, f.size-keep); err != nil {
				return nil, false, s.broke(err)
			}
		}
		if f.fin {
			return kept.Bytes(), long, nil
		}
	}
}

// control answers a control frame: a ping gets its pong with the same payload (section
// 5.5.3), a closing frame is echoed (section 5.5.1) and ends the conversation.
func (s *socket) control(op byte, payload []byte) error {
	switch op {
	case opPing:
		if s.going {
			return nil
		}
		if s.pings++; s.pings > pingLimit {
			return s.wrong("it keeps sending pings and no answer")
		}
		return s.send(opPong, payload)
	case opClose:
		c := &closure{name: s.name}
		echo := []byte{}
		if len(payload) >= 2 {
			c.code, c.reason = int(binary.BigEndian.Uint16(payload)), clean(string(payload[2:]), 100)
			echo = payload[:2]
		}
		if !s.going {
			s.going = true
			if err := s.send(opClose, echo); err != nil {
				return err
			}
		}
		return c
	}
	return nil // a pong nobody asked for needs no answer (section 5.5.3)
}

// leave ends the conversation as section 7.1.2 has it: strata's closing frame, the relay's
// own, then the connection. farewell, if there is one, is a last text message sent first.
// A relay that does not answer in time is hung up on.
func (s *socket) leave(farewell []byte) {
	defer s.hangUp()
	if s.going || s.conn.SetDeadline(s.host.Now().Add(leavePatience)) != nil {
		return
	}
	if farewell != nil && s.send(opText, farewell) != nil {
		return
	}
	s.going = true
	if s.send(opClose, binary.BigEndian.AppendUint16(nil, normal)) != nil {
		return
	}
	for {
		if _, _, err := s.message(); err != nil {
			return
		}
	}
}

// hangUp closes the connection.
func (s *socket) hangUp() {
	s.unhook()
	s.conn.Close()
}

// wrong is the error of a relay that broke the protocol.
func (s *socket) wrong(what string) error {
	return fmt.Errorf("%s does not speak WebSocket as a relay must: %s", s.name, what)
}

// tooMuch is the error of a relay that sent more than strata reads.
func (s *socket) tooMuch() error {
	return fmt.Errorf("%s sent more than the %d MiB strata reads of one conversation", s.name, readLimit>>20)
}

// broke says in words what went wrong on the connection, and keeps the class of a deadline
// that passed.
func (s *socket) broke(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) {
		return fmt.Errorf("%s hung up in the middle of the conversation", s.name)
	}
	return err
}
