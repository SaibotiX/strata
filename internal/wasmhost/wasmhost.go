// Package wasmhost runs community plugins: WebAssembly files that speak the sdk wire
// format. A plugin runs inside a sandbox with no file system, no network and no clock of
// its own; everything it can do, it does through the sdk.Host it was opened with, which is
// the same Host linked plugins get. So a community plugin can reach exactly what its
// approved manifest lists, and nothing else on the user's computer.
//
// One thing the sandbox gives a plugin that did not ask its Host: random numbers that are
// random. A plugin is to take them from Host.Random, but a file that draws them itself, or
// carries a library that does, would otherwise get the same in every run and on every
// computer, and send as a key what all its copies send.
package wasmhost

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/tetratelabs/wazero/sys"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// memoryPages caps a plugin's memory: 4096 pages of 64 KiB are 256 MiB.
	memoryPages = 4096
	// maxLine caps one line of a plugin's output. The largest legitimate line is a
	// hand-off document.
	maxLine = 16 << 20
	// maxStderr is how much of a plugin's complaints is kept for the error message.
	maxStderr = 2048
	// describeTime bounds the one run that needs no network.
	describeTime = 20 * time.Second
)

// Runtime runs plugin files. One Runtime serves all plugins.
type Runtime struct {
	runtime wazero.Runtime
	cache   wazero.CompilationCache
}

// New starts a Runtime. Compiled plugins are kept in cacheDir, so that a plugin is
// translated to machine code once and not at every start; "" keeps nothing.
//
// WithCloseOnContextDone is what stops a plugin that computes without end once its question
// is over: without it only a call into the host could be stopped. It has a cost: wazero then
// leaves the compiled code at every loop to look whether the run has ended, and a plugin
// that computes (unpacks, parses, hashes) takes several times as long for it. The check
// stays: a file anyone wrote must not be able to keep a processor busy for good.
func New(ctx context.Context, cacheDir string) (*Runtime, error) {
	config := wazero.NewRuntimeConfig().WithCloseOnContextDone(true).WithMemoryLimitPages(memoryPages)
	rt := &Runtime{}
	if cacheDir != "" {
		cache, err := wazero.NewCompilationCacheWithDir(cacheDir)
		if err != nil {
			return nil, fmt.Errorf("the plugin cache at %s cannot be used: %w", cacheDir, err)
		}
		rt.cache = cache
		config = config.WithCompilationCache(cache)
	}
	rt.runtime = wazero.NewRuntimeWithConfig(ctx, config)
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt.runtime); err != nil {
		rt.Close(ctx)
		return nil, err
	}
	if err := exportCapabilities(ctx, rt.runtime); err != nil {
		rt.Close(ctx)
		return nil, err
	}
	return rt, nil
}

// Close stops every plugin and frees the runtime.
func (rt *Runtime) Close(ctx context.Context) error {
	err := rt.runtime.Close(ctx)
	if rt.cache != nil {
		rt.cache.Close(ctx)
	}
	return err
}

// Module is one plugin file, compiled and ready to run.
type Module struct {
	rt       *Runtime
	compiled wazero.CompiledModule
}

// Load compiles a plugin file. It fails for anything that is not a plugin: a file that is
// not WebAssembly, or one that wants capabilities strata does not offer.
func (rt *Runtime) Load(ctx context.Context, wasm []byte) (*Module, error) {
	compiled, err := rt.runtime.CompileModule(ctx, wasm)
	if err != nil {
		return nil, fmt.Errorf("this file is not a strata plugin: %v", firstLine(err))
	}
	for _, f := range compiled.ImportedFunctions() {
		module, name, _ := f.Import()
		if module != "strata" && module != wasi_snapshot_preview1.ModuleName {
			compiled.Close(ctx)
			return nil, fmt.Errorf("this file is not a strata plugin: it asks for %s.%s, which strata does not offer", module, name)
		}
	}
	return &Module{rt: rt, compiled: compiled}, nil
}

// Close frees the compiled plugin.
func (m *Module) Close(ctx context.Context) error { return m.compiled.Close(ctx) }

// Describe asks the plugin for its manifest. The run gets no capabilities at all: a plugin
// that tries to contact anyone while describing itself is told no.
func (m *Module) Describe(ctx context.Context) (sdk.Manifest, error) {
	ctx, cancel := context.WithTimeout(ctx, describeTime)
	defer cancel()
	var manifest *sdk.Manifest
	err := m.run(ctx, nil, sdk.OpDescribe, nil, func(e sdk.Event) {
		if e.Manifest != nil {
			manifest = e.Manifest
		}
	})
	if err != nil {
		return sdk.Manifest{}, err
	}
	if manifest == nil {
		return sdk.Manifest{}, errors.New("the plugin did not describe itself")
	}
	return *manifest, nil
}

// Plugin wraps the file as an sdk.Plugin with the manifest the user approved. That
// manifest, not whatever the file says later, decides what the plugin may reach.
func (m *Module) Plugin(approved sdk.Manifest) sdk.Plugin {
	return sdk.Plugin{Manifest: approved, Open: func(h sdk.Host) (sdk.Network, error) {
		return &network{module: m, host: h}, nil
	}}
}

// network is a community plugin as an sdk.Network: every call is one run of the file.
type network struct {
	module *Module
	host   sdk.Host
}

func (n *network) call(ctx context.Context, op string, call sdk.Call, out sdk.Sink, onEvent func(sdk.Event)) error {
	call.Contract = sdk.Contract
	call.Settings = n.host.Settings()
	return n.module.run(ctx, n.host, op, call, func(e sdk.Event) {
		switch {
		case e.Trace != nil && out != nil:
			out.Trace(*e.Trace)
		case e.Found != nil && out != nil:
			out.Found(*e.Found)
		case e.Gone != nil && out != nil:
			out.Gone(e.Gone.Source, e.Gone.Locator)
		case e.Nothing != nil && out != nil:
			out.Nothing(e.Nothing.Source)
		case e.Unsure != nil && out != nil:
			sdk.Unsure(out, e.Unsure.Source)
		case e.Failed != nil && out != nil && e.Failed.Error != nil:
			out.Failed(e.Failed.Source, e.Failed.Error.Err())
		case onEvent != nil:
			onEvent(e)
		}
	})
}

func (n *network) Search(ctx context.Context, q sdk.Query, out sdk.Sink) error {
	return n.call(ctx, sdk.OpSearch, sdk.Call{Query: &q}, out, nil)
}

func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	return n.call(ctx, sdk.OpLocate, sdk.Call{File: &f}, out, nil)
}

func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	return n.call(ctx, sdk.OpCheck, sdk.Call{}, out, nil)
}

func (n *network) Handoff(ctx context.Context, s sdk.Sighting) (sdk.Document, error) {
	var doc *sdk.Document
	err := n.call(ctx, sdk.OpHandoff, sdk.Call{Sighting: &s}, nil, func(e sdk.Event) {
		if e.Document != nil {
			doc = e.Document
		}
	})
	if err != nil {
		return sdk.Document{}, err
	}
	if doc == nil {
		return sdk.Document{}, errors.New("the plugin returned no file")
	}
	return *doc, nil
}

func (n *network) Close() error { return nil }

// run executes the plugin once: one operation, one Call in, events out.
func (m *Module) run(ctx context.Context, host sdk.Host, op string, call any, onEvent func(sdk.Event)) error {
	var stdin bytes.Buffer
	if call != nil {
		if err := json.NewEncoder(&stdin).Encode(call); err != nil {
			return err
		}
	}
	under, end := context.WithCancel(ctx)
	state := &run{host: host, ctx: under, end: end, handles: map[int32]any{}, ended: map[int32]outcome{}, signal: make(chan struct{}, 1)}
	defer state.closeAll()
	stdout := &lines{onEvent: func(e sdk.Event) {
		if e.Error != nil {
			state.setFinal(e.Error)
			return
		}
		onEvent(e)
	}}
	stderr := &tail{}
	config := wazero.NewModuleConfig().WithName("").WithArgs("plugin", op).
		WithStdin(&stdin).WithStdout(stdout).WithStderr(stderr).WithRandSource(rand.Reader)
	instance, err := m.rt.runtime.InstantiateModule(context.WithValue(ctx, runKey{}, state), m.compiled, config)
	if instance != nil {
		instance.Close(ctx)
	}
	if stdout.err != nil {
		return stdout.err
	}
	var exit *sys.ExitError
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.As(err, &exit) && exit.ExitCode() == 0:
		return nil
	case state.final != nil:
		return state.final.Err() // the plugin's own account of what went wrong
	case errors.As(err, &exit):
		return fmt.Errorf("the plugin stopped with status %d%s", exit.ExitCode(), stderr.suffix())
	default:
		return fmt.Errorf("the plugin broke: %v%s", firstLine(err), stderr.suffix())
	}
}

// lines splits a plugin's output into events.
type lines struct {
	pending []byte
	onEvent func(sdk.Event)
	err     error
}

func (l *lines) Write(p []byte) (int, error) {
	if l.err != nil {
		return 0, l.err
	}
	l.pending = append(l.pending, p...)
	for {
		end := bytes.IndexByte(l.pending, '\n')
		if end < 0 {
			break
		}
		line := bytes.TrimSpace(l.pending[:end])
		l.pending = l.pending[end+1:]
		if len(line) == 0 {
			continue
		}
		var e sdk.Event
		if err := json.Unmarshal(line, &e); err != nil {
			l.err = fmt.Errorf("the plugin wrote something that is not an event: %.80q", line)
			return 0, l.err
		}
		l.onEvent(e)
	}
	if len(l.pending) > maxLine {
		l.err = errors.New("the plugin wrote an endless line")
		return 0, l.err
	}
	return len(p), nil
}

// tail keeps the beginning of what a plugin wrote to standard error.
type tail struct{ kept []byte }

func (t *tail) Write(p []byte) (int, error) {
	if room := maxStderr - len(t.kept); room > 0 {
		t.kept = append(t.kept, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

func (t *tail) suffix() string {
	if text := strings.TrimSpace(firstLine(errors.New(string(t.kept)))); text != "" {
		return " (" + text + ")"
	}
	return ""
}

func firstLine(err error) string {
	text, _, _ := strings.Cut(err.Error(), "\n")
	return text
}

// run is the state of one execution: the handles the plugin holds, the calls it has begun
// and not yet collected, and its last error.
type run struct {
	host sdk.Host // nil while a plugin only describes itself
	ctx  context.Context
	end  context.CancelFunc // ends what is still under way when the run is over

	mu      sync.Mutex
	next    int32
	handles map[int32]any // sdk.Conn, sdk.PacketConn, *sdk.Response, or *bytes.Reader over records or a kept value
	over    bool          // the run has ended: a connection that opens now is closed at once
	last    sdk.WireError
	final   *sdk.WireError

	// A plugin file has one thread. A call it waited for inside the host would hold every
	// goroutine it has, so the calls that can take long are begun, run here on goroutines
	// of the host's, and collected when they have ended: the plugin's rows are then asked
	// side by side, as the linked plugin asks them.
	begun    int32             // the ticket of the call begun last
	ended    map[int32]outcome // by ticket: calls that have ended and are not collected
	ready    []int32           // their tickets, in the order they ended
	signal   chan struct{}     // has room for one: something ended
	underWay sync.WaitGroup
}

// outcome is how one begun call ended: the number its import returns, for a read the
// bytes that were read, or why it failed.
type outcome struct {
	result int32
	data   []byte
	err    error
}

type runKey struct{}

func (r *run) setFinal(e *sdk.WireError) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.final = e
}

// add keeps a handle for the plugin and returns its number. After the run has ended there
// is nobody to hold it: it is closed, and the call that opened it fails.
func (r *run) add(handle any) (int32, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.over {
		closeHandle(handle)
		return 0, errors.New("the plugin has ended")
	}
	r.next++
	r.handles[r.next] = handle
	return r.next, nil
}

func (r *run) get(id int32) any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.handles[id]
}

func (r *run) take(id int32) any {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.handles[id]
	delete(r.handles, id)
	return h
}

// fail records why a host call failed and returns the value that signals failure.
func (r *run) fail(err error) int32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = sdk.ToWire(err)
	return -1
}

// now runs a call while the plugin waits inside it, as a file built before calls could be
// begun does.
func (r *run) now(call func() outcome) int32 {
	done := call()
	if done.err != nil {
		return r.fail(done.err)
	}
	return done.result
}

// begin runs a call on a goroutine of the host's and returns the ticket it is collected
// under. The call touches nothing of the plugin's memory: what it needs was copied out
// before, and what it brings is copied in when it is collected.
func (r *run) begin(call func() outcome) int32 {
	r.mu.Lock()
	r.begun++
	ticket := r.begun
	r.mu.Unlock()
	r.underWay.Add(1)
	go func() {
		defer r.underWay.Done()
		done := contained(call)
		r.mu.Lock()
		r.ended[ticket] = done
		r.ready = append(r.ready, ticket)
		r.mu.Unlock()
		select {
		case r.signal <- struct{}{}:
		default: // somebody is told already
		}
	}()
	return ticket
}

// contained runs a call so that a fault in the host's own code fails that call and not
// strata: it runs on a goroutine nobody else guards.
func contained(call func() outcome) (done outcome) {
	defer func() {
		if recovered := recover(); recovered != nil {
			done = outcome{err: fmt.Errorf("the host broke while it served the plugin (%v)", recovered)}
		}
	}()
	return call()
}

// await returns the ticket of a call that has ended, waiting for one no longer than
// patience; 0 when none ended in that time.
func (r *run) await(patience time.Duration) int32 {
	timer := time.NewTimer(patience)
	defer timer.Stop()
	for {
		r.mu.Lock()
		if len(r.ready) > 0 {
			ticket := r.ready[0]
			r.ready = r.ready[1:]
			r.mu.Unlock()
			return ticket
		}
		r.mu.Unlock()
		select {
		case <-r.signal:
		case <-timer.C:
			return 0
		case <-r.ctx.Done():
			return 0
		}
	}
}

// collect hands out how a call ended, once.
func (r *run) collect(ticket int32) (outcome, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	done, ok := r.ended[ticket]
	delete(r.ended, ticket)
	return done, ok
}

// closeAll ends the run: what is still under way is cut short, every handle is closed, and
// the calls that were begun are waited for, so that nothing of a run outlives it.
func (r *run) closeAll() {
	r.end()
	r.mu.Lock()
	r.over = true
	for id, h := range r.handles {
		closeHandle(h)
		delete(r.handles, id)
	}
	r.mu.Unlock()
	r.underWay.Wait()
}

func closeHandle(h any) error {
	switch h := h.(type) {
	case sdk.Conn:
		return h.Close()
	case *sdk.Response:
		return h.Body.Close()
	case sdk.PacketConn:
		return h.Close()
	}
	return nil
}

var errNoCapabilities = errors.New("a plugin that describes itself is given nothing: " +
	"nobody to contact, no random bytes, nothing it kept and no time to wait")

// The most one read brings, and the most a plugin is made to wait for a call to end before
// it may look whether a goroutine of its own has something to do.
const (
	maxRead  = 256 << 10
	maxAwait = time.Second
)

// exportCapabilities defines the module "strata": the only doors out of the sandbox.
//
// The calls that can take long exist twice. "dial", "read", "write", "starttls", "fetch"
// and "txt" hold the plugin until they have an answer: a file built before the others
// existed imports them. "begin_dial" and the others of that form return a ticket at once;
// "await" says which ticket has ended and "collect" hands out its answer, which is the
// number the first form returns. Both forms run the same code.
func exportCapabilities(ctx context.Context, runtime wazero.Runtime) error {
	state := func(ctx context.Context) *run { return ctx.Value(runKey{}).(*run) }
	text := func(m api.Module, ptr, n uint32) ([]byte, bool) { return m.Memory().Read(ptr, n) }
	// put copies an answer into the plugin's buffer and returns its full length, so that
	// the plugin can ask again with a larger buffer.
	put := func(m api.Module, ptr, n uint32, value any) int32 {
		raw, err := json.Marshal(value)
		if err != nil {
			return -1
		}
		if uint32(len(raw)) <= n && !m.Memory().Write(ptr, raw) {
			return -1
		}
		return int32(len(raw))
	}
	handle := func(r *run, h any, err error) outcome {
		if err != nil {
			return outcome{err: err}
		}
		id, err := r.add(h)
		return outcome{result: id, err: err}
	}

	// Each call reads what it needs out of the plugin's memory while the plugin waits,
	// and returns what is left to do, or nil when it has failed already (r.fail says why).
	dial := func(r *run, m api.Module, ptr, n uint32) func() outcome {
		raw, ok := text(m, ptr, n)
		var req sdk.DialRequest
		switch {
		case !ok || json.Unmarshal(raw, &req) != nil:
			r.fail(errors.New("the dial request could not be read"))
		case r.host == nil:
			r.fail(errNoCapabilities)
		default:
			return func() outcome {
				conn, err := r.host.Dial(r.ctx, req.Addr, req.Security)
				return handle(r, conn, err)
			}
		}
		return nil
	}
	// read fills into, which is the plugin's own buffer where the plugin waits, and one
	// of the host's where it does not.
	read := func(r *run, id int32, into []byte) func() outcome {
		var from io.Reader
		switch h := r.get(id).(type) {
		case sdk.Conn:
			from = h
		case *sdk.Response:
			from = h.Body
		case *bytes.Reader:
			from = h
		default:
			r.fail(errors.New("there is no such connection"))
			return nil
		}
		return func() outcome {
			got, err := from.Read(into)
			if got == 0 && err != nil && !errors.Is(err, io.EOF) {
				return outcome{err: err}
			}
			return outcome{result: int32(got), data: into[:got]}
		}
	}
	write := func(r *run, id int32, from []byte, ok bool) func() outcome {
		conn, isConn := r.get(id).(sdk.Conn)
		if !ok || !isConn {
			r.fail(errors.New("there is no such connection"))
			return nil
		}
		return func() outcome {
			written, err := conn.Write(from)
			if written == 0 && err != nil {
				return outcome{err: err}
			}
			return outcome{result: int32(written)}
		}
	}
	startTLS := func(r *run, m api.Module, id int32, ptr, n uint32) func() outcome {
		raw, ok := text(m, ptr, n)
		var sec sdk.Security
		conn, isConn := r.get(id).(sdk.Conn)
		if !ok || !isConn || json.Unmarshal(raw, &sec) != nil {
			r.fail(errors.New("there is no such connection"))
			return nil
		}
		return func() outcome { return outcome{err: conn.StartTLS(r.ctx, sec)} }
	}
	fetch := func(r *run, m api.Module, ptr, n uint32) func() outcome {
		raw, ok := text(m, ptr, n)
		var req sdk.Request
		switch {
		case !ok || json.Unmarshal(raw, &req) != nil:
			r.fail(errors.New("the request could not be read"))
		case r.host == nil:
			r.fail(errNoCapabilities)
		default:
			return func() outcome {
				res, err := r.host.Fetch(r.ctx, req)
				return handle(r, res, err)
			}
		}
		return nil
	}
	lookupTXT := func(r *run, m api.Module, ptr, n uint32) func() outcome {
		raw, ok := text(m, ptr, n)
		switch {
		case !ok:
			r.fail(errors.New("the name to look up could not be read"))
		case r.host == nil:
			r.fail(errNoCapabilities)
		default:
			name := string(raw)
			return func() outcome {
				records, err := r.host.LookupTXT(r.ctx, name)
				if err != nil {
					return outcome{err: err}
				}
				if records == nil {
					records = []string{}
				}
				listed, err := json.Marshal(records)
				return handle(r, bytes.NewReader(listed), err)
			}
		}
		return nil
	}
	// held runs a call while the plugin waits in it; begun starts it and returns a ticket.
	held := func(r *run, call func() outcome) int32 {
		if call == nil {
			return -1
		}
		return r.now(call)
	}
	begun := func(r *run, call func() outcome) int32 {
		if call == nil {
			return -1
		}
		return r.begin(call)
	}

	_, err := runtime.NewHostModuleBuilder("strata").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, ptr, n uint32) int32 {
		r := state(ctx)
		return held(r, dial(r, m, ptr, n))
	}).Export("dial").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, ptr, n uint32) int32 {
		r := state(ctx)
		return begun(r, dial(r, m, ptr, n))
	}).Export("begin_dial").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, handle int32, ptr, n uint32) int32 {
		r := state(ctx)
		buf, ok := m.Memory().Read(ptr, n) // a view: the host fills the plugin's own buffer
		if !ok {
			return r.fail(errors.New("the read buffer is outside the plugin's memory"))
		}
		return held(r, read(r, handle, buf))
	}).Export("read").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, handle int32, n uint32) int32 {
		r := state(ctx)
		return begun(r, read(r, handle, make([]byte, min(n, maxRead))))
	}).Export("begin_read").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, handle int32, ptr, n uint32) int32 {
		r := state(ctx)
		buf, ok := m.Memory().Read(ptr, n)
		return held(r, write(r, handle, buf, ok))
	}).Export("write").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, handle int32, ptr, n uint32) int32 {
		r := state(ctx)
		buf, ok := m.Memory().Read(ptr, n)
		return begun(r, write(r, handle, bytes.Clone(buf), ok)) // copied: the plugin goes on meanwhile
	}).Export("begin_write").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, handle int32) int32 {
		r := state(ctx)
		if err := closeHandle(r.take(handle)); err != nil {
			return r.fail(err)
		}
		return 0
	}).Export("close").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, handle int32, unixMillis int64) int32 {
		r := state(ctx)
		// A connection or a socket for packets: both take a deadline the same way.
		conn, ok := r.get(handle).(interface{ SetDeadline(time.Time) error })
		if !ok {
			return r.fail(errors.New("there is no such connection"))
		}
		var at time.Time
		if unixMillis != 0 {
			at = time.UnixMilli(unixMillis)
		}
		if err := conn.SetDeadline(at); err != nil {
			return r.fail(err)
		}
		return 0
	}).Export("deadline").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, handle int32, ptr, n uint32) int32 {
		r := state(ctx)
		return held(r, startTLS(r, m, handle, ptr, n))
	}).Export("starttls").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, handle int32, ptr, n uint32) int32 {
		r := state(ctx)
		return begun(r, startTLS(r, m, handle, ptr, n))
	}).Export("begin_starttls").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, ptr, n uint32) int32 {
		r := state(ctx)
		return held(r, fetch(r, m, ptr, n))
	}).Export("fetch").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, ptr, n uint32) int32 {
		r := state(ctx)
		return begun(r, fetch(r, m, ptr, n))
	}).Export("begin_fetch").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, handle int32, ptr, n uint32) int32 {
		r := state(ctx)
		res, ok := r.get(handle).(*sdk.Response)
		if !ok {
			return r.fail(errors.New("there is no such response"))
		}
		return put(m, ptr, n, sdk.ResponseHead{Status: res.Status, Header: res.Header, URL: res.URL})
	}).Export("head").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, handle int32, ptr, n uint32) int32 {
		// The certificate a server showed on an encrypted connection; 0 for a
		// connection that is not encrypted.
		r := state(ctx)
		conn, ok := r.get(handle).(sdk.Conn)
		if !ok {
			return r.fail(errors.New("there is no such connection"))
		}
		shown, encrypted := conn.Certificate()
		if !encrypted {
			return 0
		}
		return put(m, ptr, n, shown)
	}).Export("certificate").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, ptr, n uint32) int32 {
		r := state(ctx)
		r.mu.Lock()
		last := r.last
		r.mu.Unlock()
		return put(m, ptr, n, last)
	}).Export("error").
		NewFunctionBuilder().WithFunc(func(ctx context.Context) int64 {
		r := state(ctx)
		if r.host == nil {
			return 0
		}
		return r.host.Now().UnixNano()
	}).Export("now").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, ptr, n uint32) int32 {
		r := state(ctx)
		buf, ok := m.Memory().Read(ptr, n) // a view: the host fills the plugin's own buffer
		if !ok {
			return r.fail(errors.New("the buffer for random bytes is outside the plugin's memory"))
		}
		if r.host == nil {
			return r.fail(errNoCapabilities)
		}
		r.host.Random(buf)
		return 0
	}).Export("random").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, millis int64) int32 {
		// The one way a file waits: the host waits for it, on a goroutine of its own, and
		// the wait ends with the run at the latest.
		r := state(ctx)
		if r.host == nil {
			return r.fail(errNoCapabilities)
		}
		return r.begin(func() outcome {
			return outcome{err: r.host.Wait(r.ctx, time.Duration(max(millis, 0))*time.Millisecond)}
		})
	}).Export("begin_wait").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, ptr, n uint32) int32 {
		r := state(ctx)
		return held(r, lookupTXT(r, m, ptr, n))
	}).Export("txt").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, ptr, n uint32) int32 {
		r := state(ctx)
		return begun(r, lookupTXT(r, m, ptr, n))
	}).Export("begin_txt").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, millis uint32) int32 {
		return state(ctx).await(min(time.Duration(millis)*time.Millisecond, maxAwait))
	}).Export("await").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, ticket int32, ptr, n, whyPtr, whyLen uint32) int32 {
		// The answer of a call that was begun: the number its other form returns, with
		// what a read brought copied into the plugin's buffer. A failure is a negative
		// number, the length of the error that was written to the second buffer.
		r := state(ctx)
		done, ok := r.collect(ticket)
		if !ok {
			done.err = errors.New("there is no such call to collect")
		}
		if done.err == nil && len(done.data) > 0 && (uint32(len(done.data)) > n || !m.Memory().Write(ptr, done.data)) {
			done.err = errors.New("the read buffer is outside the plugin's memory")
		}
		if done.err == nil {
			return done.result
		}
		why := sdk.ToWire(done.err)
		raw, err := json.Marshal(why)
		if err == nil && uint32(len(raw)) > whyLen { // say the class at least, and what fits of the words
			why.Message = strings.ToValidUTF8(why.Message[:min(len(why.Message), int(whyLen)/8)], "")
			raw, err = json.Marshal(why)
		}
		if err != nil || uint32(len(raw)) > whyLen || !m.Memory().Write(whyPtr, raw) {
			return -1
		}
		return -int32(len(raw))
	}).Export("collect").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, ptr, n uint32) int32 {
		r := state(ctx)
		key, ok := text(m, ptr, n)
		if !ok {
			return r.fail(errors.New("the key to load could not be read"))
		}
		if r.host == nil {
			return r.fail(errNoCapabilities)
		}
		value, err := r.host.Load(string(key))
		switch {
		case err != nil:
			return r.fail(err)
		case len(value) == 0:
			return 0 // no handle: nothing is kept under the key
		}
		id, err := r.add(bytes.NewReader(value))
		if err != nil {
			return r.fail(err)
		}
		return id
	}).Export("load").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, keyPtr, keyLen, valuePtr, valueLen uint32, untilNanos int64) int32 {
		r := state(ctx)
		key, ok := text(m, keyPtr, keyLen)
		value, okValue := m.Memory().Read(valuePtr, valueLen)
		if !ok || !okValue {
			return r.fail(errors.New("what the plugin wants kept could not be read"))
		}
		if r.host == nil {
			return r.fail(errNoCapabilities)
		}
		var until time.Time
		if untilNanos != 0 {
			until = time.Unix(0, untilNanos)
		}
		// The value is a view of the plugin's memory: copied, because the store keeps it.
		if err := r.host.Store(string(key), bytes.Clone(value), until); err != nil {
			return r.fail(err)
		}
		return 0
	}).Export("store").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, keyPtr, keyLen, valuePtr, valueLen uint32, untilNanos int64) int32 {
		r := state(ctx)
		key, ok := text(m, keyPtr, keyLen)
		value, okValue := m.Memory().Read(valuePtr, valueLen)
		if !ok || !okValue {
			return r.fail(errors.New("what the plugin wants to claim could not be read"))
		}
		if r.host == nil {
			return r.fail(errNoCapabilities)
		}
		var until time.Time
		if untilNanos != 0 {
			until = time.Unix(0, untilNanos)
		}
		taken, err := r.host.Claim(string(key), bytes.Clone(value), until)
		switch {
		case err != nil:
			return r.fail(err)
		case taken:
			return 1
		}
		return 0
	}).Export("claim").
		NewFunctionBuilder().WithFunc(func(ctx context.Context) int32 {
		// A socket for packets. Opening one contacts nobody and takes no time.
		r := state(ctx)
		if r.host == nil {
			return r.fail(errNoCapabilities)
		}
		socket, err := r.host.Packets()
		if err != nil {
			return r.fail(err)
		}
		id, err := r.add(socket)
		if err != nil {
			return r.fail(err)
		}
		return id
	}).Export("packets").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, handle int32, addrPtr, addrLen, ptr, n uint32) int32 {
		r := state(ctx)
		socket, isSocket := r.get(handle).(sdk.PacketConn)
		addr, okAddr := text(m, addrPtr, addrLen)
		buf, ok := m.Memory().Read(ptr, n)
		if !isSocket || !okAddr || !ok {
			return r.fail(errors.New("there is no such socket for packets"))
		}
		to, packet := string(addr), bytes.Clone(buf) // copied: the plugin goes on meanwhile
		return r.begin(func() outcome { return outcome{err: socket.Send(r.ctx, to, packet)} })
	}).Export("begin_send").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, handle int32, n uint32) int32 {
		// The next packet, behind who sent it: one byte with the length of the sender's
		// address, the address, the packet.
		r := state(ctx)
		socket, isSocket := r.get(handle).(sdk.PacketConn)
		if !isSocket {
			return r.fail(errors.New("there is no such socket for packets"))
		}
		return r.begin(func() outcome {
			room := make([]byte, min(n, sdk.PacketRoom))
			got, from, err := socket.Receive(room)
			if err != nil {
				return outcome{err: err}
			}
			if len(from) > sdk.PacketSender {
				return outcome{err: errors.New("the sender of a packet has an address too long to hand over")}
			}
			data := append(append([]byte{byte(len(from))}, from...), room[:got]...)
			return outcome{result: int32(len(data)), data: data}
		})
	}).Export("begin_receive").
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, handle int32, addrPtr, addrLen, ptr, n uint32) int32 {
		// Where the socket's packets to a destination go: the text, or 0 for "not known".
		r := state(ctx)
		socket, isSocket := r.get(handle).(sdk.PacketConn)
		addr, okAddr := text(m, addrPtr, addrLen)
		if !isSocket || !okAddr {
			return r.fail(errors.New("there is no such socket for packets"))
		}
		at := socket.Destination(string(addr))
		if uint32(len(at)) > n || !m.Memory().Write(ptr, []byte(at)) {
			return 0
		}
		return int32(len(at))
	}).Export("destination").
		Instantiate(ctx)
	return err
}
