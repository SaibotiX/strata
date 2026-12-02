//go:build wasip1

package sdk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"time"
	"unsafe"
)

// The capabilities a WebAssembly plugin has are these imports and nothing else. A negative
// result means failure; lastError says why.
//
// A plugin file has one thread: while it is inside a call to the host, none of its
// goroutines runs. So the calls that can take long are begun, not waited for: each
// "begin" import returns a ticket at once, the goroutine that began it sleeps, and one
// goroutine of this package asks the host which tickets have ended (hostAwait) and wakes
// their owners with the answers (hostCollect). A plugin that asks its rows from goroutines
// of its own is then answered side by side, as it is when linked into strata.

//go:wasmimport strata begin_dial
func hostBeginDial(req unsafe.Pointer, n uint32) int32

//go:wasmimport strata begin_read
func hostBeginRead(handle int32, n uint32) int32

//go:wasmimport strata begin_write
func hostBeginWrite(handle int32, buf unsafe.Pointer, n uint32) int32

//go:wasmimport strata close
func hostClose(handle int32) int32

//go:wasmimport strata deadline
func hostDeadline(handle int32, unixMillis int64) int32

//go:wasmimport strata begin_starttls
func hostBeginStartTLS(handle int32, req unsafe.Pointer, n uint32) int32

//go:wasmimport strata certificate
func hostCertificate(handle int32, buf unsafe.Pointer, n uint32) int32

//go:wasmimport strata begin_fetch
func hostBeginFetch(req unsafe.Pointer, n uint32) int32

//go:wasmimport strata await
func hostAwait(millis uint32) int32

//go:wasmimport strata collect
func hostCollect(ticket int32, buf unsafe.Pointer, n uint32, why unsafe.Pointer, whyLen uint32) int32

//go:wasmimport strata head
func hostHead(handle int32, buf unsafe.Pointer, n uint32) int32

//go:wasmimport strata error
func hostError(buf unsafe.Pointer, n uint32) int32

//go:wasmimport strata now
func hostNow() int64

//go:wasmimport strata begin_wait
func hostBeginWait(millis int64) int32

//go:wasmimport strata random
func hostRandom(buf unsafe.Pointer, n uint32) int32

//go:wasmimport strata begin_txt
func hostBeginLookupTXT(name unsafe.Pointer, n uint32) int32

//go:wasmimport strata packets
func hostPackets() int32

//go:wasmimport strata begin_send
func hostBeginSend(handle int32, addr unsafe.Pointer, n uint32, buf unsafe.Pointer, m uint32) int32

//go:wasmimport strata begin_receive
func hostBeginReceive(handle int32, n uint32) int32

//go:wasmimport strata destination
func hostDestination(handle int32, addr unsafe.Pointer, n uint32, buf unsafe.Pointer, m uint32) int32

//go:wasmimport strata load
func hostLoad(key unsafe.Pointer, n uint32) int32

//go:wasmimport strata store
func hostStore(key unsafe.Pointer, n uint32, value unsafe.Pointer, m uint32, untilNanos int64) int32

//go:wasmimport strata claim
func hostClaim(key unsafe.Pointer, n uint32, value unsafe.Pointer, m uint32, untilNanos int64) int32

// Main runs a plugin as a WebAssembly command: it answers the one operation named in
// argv[1] and exits. It describes the plugin as a file is (Plugin.AsFile), without the
// switch of a namer, since the plugin's namers do not run here. A plugin's wasm/main.go is nothing but a call to Main.
func Main(p Plugin) {
	out := json.NewEncoder(os.Stdout)
	if len(os.Args) < 2 {
		out.Encode(Event{Error: &WireError{Reason: ReasonFailed, Message: "no operation was named"}})
		os.Exit(2)
	}
	if os.Args[1] == OpDescribe {
		manifest := p.AsFile()
		out.Encode(Event{Manifest: &manifest})
		return
	}
	if err := answer(p, os.Args[1], out); err != nil {
		wire := ToWire(err)
		out.Encode(Event{Error: &wire})
		os.Exit(1)
	}
}

func answer(p Plugin, op string, out *json.Encoder) error {
	var call Call
	if err := json.NewDecoder(os.Stdin).Decode(&call); err != nil {
		return fmt.Errorf("the call could not be read: %v", err)
	}
	network, err := p.Open(guestHost{settings: call.Settings})
	if err != nil {
		return err
	}
	defer network.Close()
	ctx := context.Background() // the host ends the run when the deadline passes
	sink := guestSink{out}
	switch {
	case op == OpSearch && call.Query != nil:
		return network.Search(ctx, *call.Query, sink)
	case op == OpLocate && call.File != nil:
		return network.Locate(ctx, *call.File, sink)
	case op == OpCheck:
		return network.Check(ctx, sink)
	case op == OpHandoff && call.Sighting != nil:
		doc, err := network.Handoff(ctx, *call.Sighting)
		if err != nil {
			return err
		}
		return out.Encode(Event{Document: &doc})
	}
	return fmt.Errorf("%w: operation %q", ErrUnsupported, op)
}

type guestSink struct{ out *json.Encoder }

func (s guestSink) Trace(line string) { s.out.Encode(Event{Trace: &line}) }
func (s guestSink) Found(f Sighting)  { s.out.Encode(Event{Found: &f}) }
func (s guestSink) Gone(source, locator string) {
	s.out.Encode(Event{Gone: &SourceEvent{Source: source, Locator: locator}})
}
func (s guestSink) Nothing(source string) { s.out.Encode(Event{Nothing: &SourceEvent{Source: source}}) }
func (s guestSink) Unsure(source string)  { s.out.Encode(Event{Unsure: &SourceEvent{Source: source}}) }
func (s guestSink) Failed(source string, err error) {
	if err == nil {
		return
	}
	wire := ToWire(err)
	s.out.Encode(Event{Failed: &SourceEvent{Source: source, Error: &wire}})
}

// begun is what the goroutines of the file wait for the host to finish.
var begun struct {
	mu      sync.Mutex
	waiting map[int32]*waiter // by ticket
	asking  bool              // the goroutine that asks the host for ended tickets runs
}

// waiter is one goroutine asleep until its call has ended.
type waiter struct {
	into []byte // where the bytes of a read go
	done chan ended
}

type ended struct {
	result int32
	err    error
}

// awaitPatience is how long the host may hold the file while no call has ended. All that
// time no goroutine of the file runs, so it is short: one that has something to do other
// than wait for the host is kept from it no longer than this.
const awaitPatience = 10 // milliseconds

// await sleeps until the call begun under ticket has ended and returns what its import
// returns; the bytes of a read are in into by then. A ticket below zero is a call the
// host refused to begin.
func await(ticket int32, into []byte) (int32, error) {
	if ticket < 0 {
		return 0, lastError()
	}
	w := &waiter{into: into, done: make(chan ended, 1)}
	begun.mu.Lock()
	if begun.waiting == nil {
		begun.waiting = map[int32]*waiter{}
	}
	begun.waiting[ticket] = w
	if !begun.asking {
		begun.asking = true
		go collectEnded()
	}
	begun.mu.Unlock()
	answer := <-w.done
	return answer.result, answer.err
}

// collectEnded runs while a goroutine waits for the host: it asks which call has ended,
// wakes its owner, and lets every goroutine that can go on do so before it asks again.
func collectEnded() {
	why := make([]byte, 4096)
	for {
		begun.mu.Lock()
		if len(begun.waiting) == 0 {
			begun.asking = false
			begun.mu.Unlock()
			return
		}
		begun.mu.Unlock()
		if ticket := hostAwait(awaitPatience); ticket > 0 {
			begun.mu.Lock()
			w := begun.waiting[ticket]
			delete(begun.waiting, ticket)
			begun.mu.Unlock()
			if w != nil {
				w.done <- collect(ticket, w.into, why)
			}
		}
		runtime.Gosched()
	}
}

// collect fetches the answer of a call that has ended. A failure comes as a negative
// number: the length of the error the host wrote into why.
func collect(ticket int32, into, why []byte) ended {
	result := hostCollect(ticket, pointer(into), uint32(len(into)), pointer(why), uint32(len(why)))
	if result >= 0 {
		return ended{result: result}
	}
	var wire WireError
	if n := int(-result); n > len(why) || json.Unmarshal(why[:n], &wire) != nil {
		return ended{err: errors.New("the host refused without saying why")}
	}
	return ended{err: wire.Err()}
}

// lastError fetches why the last host call failed.
func lastError() error {
	buf := make([]byte, 4096)
	n := hostError(unsafe.Pointer(&buf[0]), uint32(len(buf)))
	var wire WireError
	if n <= 0 || int(n) > len(buf) || json.Unmarshal(buf[:n], &wire) != nil {
		return errors.New("the host refused without saying why")
	}
	return wire.Err()
}

func pointer(b []byte) unsafe.Pointer {
	if len(b) == 0 {
		return nil
	}
	return unsafe.Pointer(&b[0])
}

type guestHost struct{ settings Settings }

func (h guestHost) Settings() Settings { return h.settings }
func (h guestHost) Now() time.Time     { return time.Unix(0, hostNow()).UTC() }

// Wait has the host wait, and the goroutine that asked sleeps meanwhile like one that
// waits for an answer: the file's other goroutines go on. A part of a millisecond is
// waited as a whole one.
func (h guestHost) Wait(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil || d <= 0 {
		return err
	}
	_, err := await(hostBeginWait(int64((d+time.Millisecond-1)/time.Millisecond)), nil)
	return err
}

// Random never returns with bytes the host did not draw: a key of zeros passed off as
// random would be worse than a plugin that stops.
func (h guestHost) Random(p []byte) {
	if len(p) > 0 && hostRandom(pointer(p), uint32(len(p))) < 0 {
		panic(fmt.Sprintf("the host handed out no random bytes: %v", lastError()))
	}
}

// Load gets the value as a handle that is read like a response's body; no handle, 0, says
// that nothing is kept under the key.
func (h guestHost) Load(key string) ([]byte, error) {
	handle := hostLoad(pointer([]byte(key)), uint32(len(key)))
	switch {
	case handle < 0:
		return nil, lastError()
	case handle == 0:
		return nil, nil
	}
	kept := &guestConn{handle: handle}
	defer kept.Close()
	value, err := io.ReadAll(kept)
	if err != nil {
		return nil, errors.New("the host returned an unreadable value")
	}
	return value, nil
}

// Store hands the moment over in nanoseconds since 1970, and 0 for a value kept for good.
func (h guestHost) Store(key string, value []byte, until time.Time) error {
	var nanos int64
	if !until.IsZero() {
		nanos = until.UnixNano()
	}
	if hostStore(pointer([]byte(key)), uint32(len(key)), pointer(value), uint32(len(value)), nanos) < 0 {
		return lastError()
	}
	return nil
}

// Claim hands the moment over as Store does; the host answers 1 where the key was taken.
func (h guestHost) Claim(key string, value []byte, until time.Time) (bool, error) {
	var nanos int64
	if !until.IsZero() {
		nanos = until.UnixNano()
	}
	switch hostClaim(pointer([]byte(key)), uint32(len(key)), pointer(value), uint32(len(value)), nanos) {
	case 1:
		return true, nil
	case 0:
		return false, nil
	}
	return false, lastError()
}

func (h guestHost) Dial(ctx context.Context, addr string, sec Security) (Conn, error) {
	req, err := json.Marshal(DialRequest{Addr: addr, Security: sec})
	if err != nil {
		return nil, err
	}
	handle, err := await(hostBeginDial(pointer(req), uint32(len(req))), nil)
	if err != nil {
		return nil, err
	}
	return &guestConn{handle: handle}, nil
}

// LookupTXT gets the records as a handle that is read like a response's body: one JSON
// list of strings.
func (h guestHost) LookupTXT(ctx context.Context, name string) ([]string, error) {
	handle, err := await(hostBeginLookupTXT(pointer([]byte(name)), uint32(len(name))), nil)
	if err != nil {
		return nil, err
	}
	answer := &guestConn{handle: handle}
	defer answer.Close()
	raw, err := io.ReadAll(answer)
	var records []string
	if err != nil || json.Unmarshal(raw, &records) != nil {
		return nil, errors.New("the host returned unreadable text records")
	}
	return records, nil
}

func (h guestHost) Fetch(ctx context.Context, req Request) (*Response, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	handle, err := await(hostBeginFetch(pointer(raw), uint32(len(raw))), nil)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 16*1024)
	n := hostHead(handle, pointer(buf), uint32(len(buf)))
	if int(n) > len(buf) { // the head did not fit: ask again with room for all of it
		buf = make([]byte, n)
		n = hostHead(handle, pointer(buf), uint32(len(buf)))
	}
	var head ResponseHead
	if n < 0 || json.Unmarshal(buf[:n], &head) != nil {
		hostClose(handle)
		return nil, errors.New("the host returned an unreadable response")
	}
	return &Response{Status: head.Status, Header: head.Header, URL: head.URL, Body: &guestConn{handle: handle}}, nil
}

// Packets has the host open the socket; nothing is waited for.
func (h guestHost) Packets() (PacketConn, error) {
	handle := hostPackets()
	if handle < 0 {
		return nil, lastError()
	}
	return &guestPackets{guestConn: guestConn{handle: handle}}, nil
}

// guestPackets is a socket for packets held by the host. Its deadline and its closing
// are a connection's.
type guestPackets struct {
	guestConn
	room []byte // where the host puts a packet behind its sender; one goroutine receives
}

func (c *guestPackets) Send(ctx context.Context, addr string, p []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := await(hostBeginSend(c.handle, pointer([]byte(addr)), uint32(len(addr)), pointer(p), uint32(len(p))), nil)
	return err
}

// Destination asks the host, which looked the name up.
func (c *guestPackets) Destination(addr string) string {
	room := make([]byte, PacketSender)
	n := hostDestination(c.handle, pointer([]byte(addr)), uint32(len(addr)), pointer(room), uint32(len(room)))
	if n <= 0 || int(n) > len(room) {
		return ""
	}
	return string(room[:n])
}

// Receive gets the sender and the packet in one piece: a byte that says how long the
// sender's address is, the address, and the packet, cut to the room p has.
func (c *guestPackets) Receive(p []byte) (int, string, error) {
	if need := 1 + PacketSender + len(p); len(c.room) < need {
		c.room = make([]byte, need)
	}
	n, err := await(hostBeginReceive(c.handle, uint32(len(p))), c.room)
	if err != nil {
		return 0, "", err
	}
	got := c.room[:n]
	if len(got) < 1 || len(got) < 1+int(got[0]) {
		return 0, "", errors.New("the host returned an unreadable packet")
	}
	from, packet := string(got[1:1+got[0]]), got[1+got[0]:]
	return copy(p, packet), from, nil
}

// guestConn is a connection or a response body held by the host.
type guestConn struct{ handle int32 }

func (c *guestConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n, err := await(hostBeginRead(c.handle, uint32(len(p))), p)
	switch {
	case err != nil:
		return 0, err
	case n == 0:
		return 0, io.EOF
	}
	return int(n), nil
}

func (c *guestConn) Write(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		n, err := await(hostBeginWrite(c.handle, pointer(p[written:]), uint32(len(p)-written)), nil)
		if err != nil {
			return written, err
		}
		if n <= 0 {
			return written, io.ErrShortWrite
		}
		written += int(n)
	}
	return written, nil
}

func (c *guestConn) Close() error {
	if hostClose(c.handle) < 0 {
		return lastError()
	}
	return nil
}

func (c *guestConn) SetDeadline(t time.Time) error {
	var millis int64
	if !t.IsZero() {
		millis = t.UnixMilli()
	}
	if hostDeadline(c.handle, millis) < 0 {
		return lastError()
	}
	return nil
}

// Certificate asks the host; 0 says that the connection is not encrypted.
func (c *guestConn) Certificate() (Certificate, bool) {
	buf := make([]byte, 512)
	n := hostCertificate(c.handle, pointer(buf), uint32(len(buf)))
	var shown Certificate
	if n <= 0 || int(n) > len(buf) || json.Unmarshal(buf[:n], &shown) != nil {
		return Certificate{}, false
	}
	return shown, true
}

func (c *guestConn) StartTLS(ctx context.Context, sec Security) error {
	req, err := json.Marshal(sec)
	if err != nil {
		return err
	}
	_, err = await(hostBeginStartTLS(c.handle, pointer(req), uint32(len(req))), nil)
	return err
}
