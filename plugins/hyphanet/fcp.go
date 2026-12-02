package hyphanet

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/SaibotiX/strata/sdk"
)

// FCP version 2 is how a program talks to a Hyphanet node: messages of text lines over one
// TCP connection to a port on this computer. A message is a name, fields "Key=Value" and
// the line "EndMessage"; one that carries bytes ends in "Data" instead and the bytes
// follow. Both sides send whenever they have something to say, and an answer names the
// request it belongs to in its field Identifier. This file is the connection: the hello,
// writing a message and reading one. What is asked over it stands in ask.go and namer.go.

const (
	// nodeAddress is where a node listens for FCP unless its owner chose otherwise.
	nodeAddress = "127.0.0.1:9481"
	// helloPatience bounds the hello and every other question the node answers from what
	// it knows itself. The node is on this computer and answers in milliseconds.
	helloPatience = 10 * time.Second
	// maxLine bounds one line the node sends. Its longest are a key with a long path and
	// the description of an error, a few hundred bytes.
	maxLine = 16 << 10
	// maxFields bounds one message. The longest that is read is the node's configuration,
	// a few hundred fields.
	maxFields = 4096
)

// message is one FCP message as the node sent it.
type message struct {
	name   string
	fields map[string]string
}

// session is one connection to the node, after the hello.
type session struct {
	host  sdk.Host
	conn  sdk.Conn
	r     *bufio.Reader
	trace func(line string)
	stop  func() bool // ends the watch on the caller's context
}

// connect opens a connection and says hello. A node that cannot be reached or does not
// answer as a node is "not set up": the sentence says what to start.
func connect(ctx context.Context, h sdk.Host, trace func(string)) (*session, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("asking Hyphanet was cut short: %w", context.Cause(ctx))
	}
	conn, err := h.Dial(ctx, nodeAddress, sdk.Security{Mode: sdk.Plain})
	if err != nil {
		return nil, fmt.Errorf("%w: no Hyphanet node answers on this computer at port 9481. Start your Hyphanet (Freenet) node, "+
			"and see in its settings that its client protocol (FCP) is switched on at that port (%v)", sdk.ErrNotReady, err)
	}
	s := &session{host: h, conn: conn, r: bufio.NewReaderSize(conn, maxLine), trace: trace}
	// Whoever asked may stop waiting: hanging up ends every request of this connection
	// at the node, and the read that waits here returns.
	s.stop = context.AfterFunc(ctx, func() { conn.Close() })
	if err := s.hello(); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// hello names strata to the node. The node lets one connection have a name: a second one
// under the same name ends the first. So random bytes stand behind the word, which lets
// two files be asked about at once and a key be asked for beside a question. They are
// drawn for this connection alone and shown nowhere.
func (s *session) hello() error {
	var id [8]byte
	s.host.Random(id[:])
	s.conn.SetDeadline(s.host.Now().Add(helloPatience))
	s.trace("> ClientHello: strata, FCP 2.0")
	if err := s.send("ClientHello", "Name=strata-"+hex.EncodeToString(id[:]), "ExpectedVersion=2.0"); err != nil {
		return fmt.Errorf("%w: the program at port 9481 of this computer took no hello (%v). Is it your Hyphanet node?", sdk.ErrNotReady, err)
	}
	m, err := s.read()
	if err != nil {
		return fmt.Errorf("%w: the program at port 9481 of this computer did not answer as a Hyphanet node does (%v). "+
			"Is your node running, with its client protocol (FCP) at that port?", sdk.ErrNotReady, err)
	}
	if m.name != "NodeHello" {
		return fmt.Errorf("%w: the program at port 9481 of this computer answered the hello with %q, and a Hyphanet node answers NodeHello%s",
			sdk.ErrNotReady, m.name, m.said())
	}
	s.trace(fmt.Sprintf("< NodeHello: version %s, FCP %s", orUnknown(m.fields["Version"]), orUnknown(m.fields["FCPVersion"])))
	return nil
}

// standing asks the node how many other nodes it is connected to, and fails where that
// is none. The answer (NodeData) also holds who the node is and where it is reached, and
// some hundred figures: one number of it is read, and nothing else is traced or kept.
func (s *session) standing(ctx context.Context) error {
	s.conn.SetDeadline(s.host.Now().Add(helloPatience))
	s.trace("> GetNode: to how many other nodes is this one connected?")
	err := s.send("GetNode", "WithVolatile=true")
	for err == nil {
		var m message
		if m, err = s.read(); err != nil {
			break
		}
		switch m.name {
		case "NodeData":
			peers, err := strconv.Atoi(m.fields["volatile.numberOfConnected"])
			switch {
			case err != nil || peers < 0:
				s.trace("< NodeData: the node does not say to how many other nodes it is connected")
			case peers == 0:
				s.trace("< NodeData: connected to no other node")
				return fmt.Errorf("%w: your Hyphanet node runs and is connected to no other node, so it can find nothing on Hyphanet. "+
					"A node needs some minutes after its start; its own pages say how it is connected", sdk.ErrUnreachable)
			case peers == 1:
				s.trace("< NodeData: connected to 1 other node")
			default:
				s.trace(fmt.Sprintf("< NodeData: connected to %d other nodes", peers))
			}
			return nil
		case "ProtocolError":
			s.trace("< ProtocolError: the node does not tell this program how it is connected" + m.said())
			return nil
		}
	}
	if ctx.Err() != nil {
		return fmt.Errorf("asking Hyphanet was cut short: %w", context.Cause(ctx))
	}
	return fmt.Errorf("%w: your Hyphanet node said hello and then did not say how it is connected (%v)", sdk.ErrUnreachable, err)
}

func orUnknown(text string) string {
	if text == "" {
		return "not told"
	}
	return text
}

// close hangs up. For the node that ends every request the connection carried.
func (s *session) close() {
	s.stop()
	s.conn.Close()
}

// send writes one message without bytes behind it. Every line is the plugin's own text or
// was checked to be one line before.
func (s *session) send(name string, fields ...string) error {
	_, err := io.WriteString(s.conn, name+"\n"+strings.Join(fields, "\n")+"\nEndMessage\n")
	return err
}

// read returns the next message. It fails on a line or a message beyond the bounds, on
// text that is no message, and on a message that carries bytes: strata asks for none.
func (s *session) read() (message, error) {
	m := message{fields: map[string]string{}}
	for m.name == "" { // blank lines between messages mean nothing
		line, err := s.line()
		if err != nil {
			return message{}, err
		}
		m.name = line
	}
	if strings.ContainsRune(m.name, '=') || strings.ContainsFunc(m.name, unicode.IsSpace) {
		return message{}, errors.New("it sent a line that begins no FCP message")
	}
	for lines := 0; ; lines++ {
		line, err := s.line()
		if err == io.EOF {
			err = io.ErrUnexpectedEOF // inside a message the end is a break
		}
		if err != nil {
			return message{}, err
		}
		switch key, value, found := strings.Cut(line, "="); {
		case line == "EndMessage":
			return m, nil
		case line == "Data":
			return message{}, fmt.Errorf("it sent bytes behind a message %s, and strata asks for none", m.name)
		case !found || key == "":
			return message{}, fmt.Errorf("it sent a line inside a message %s that is no field", m.name)
		case lines >= maxFields: // counted by lines: a field sent again must not go on for ever
			return message{}, fmt.Errorf("it sent a message %s of more than %d fields", m.name, maxFields)
		default:
			m.fields[key] = value
		}
	}
}

// line reads one line, without its end, as valid UTF-8 without control characters.
func (s *session) line() (string, error) {
	raw, err := s.r.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		return "", fmt.Errorf("it sent a line longer than %d bytes", maxLine)
	}
	if err == io.EOF && len(raw) > 0 {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return "", err
	}
	line := strings.ToValidUTF8(strings.TrimRight(string(raw), "\r\n"), "?")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, line), nil
}

// said writes what a message of the node says in its own words, for a sentence: the
// description of its code, and what it adds to that.
func (m message) said() string {
	var parts []string
	for _, key := range []string{"CodeDescription", "ExtraDescription"} {
		if text := strings.TrimSpace(m.fields[key]); text != "" && text != "null" {
			parts = append(parts, text)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return ": " + shown(strings.Join(parts, "; "))
}

// code returns the number in the field Code, or -1.
func (m message) code() int {
	n, err := strconv.Atoi(m.fields["Code"])
	if err != nil {
		return -1
	}
	return n
}

// isTimeout reports whether a read ended because the deadline of the connection passed.
func isTimeout(err error) bool {
	var timeout interface{ Timeout() bool }
	return errors.As(err, &timeout) && timeout.Timeout()
}
