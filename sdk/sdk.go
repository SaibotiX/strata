// Package sdk is the contract between the strata core and a network plugin.
//
// A plugin owns the knowledge of one protocol family and nothing else. It never opens a
// socket, reads a file, looks at a clock, waits, draws a random number or keeps anything
// from one call to the next itself: it asks its Host.
// It states facts (this copy is there, this one is gone, this source holds nothing) and
// leaves every judgement, such as whether a copy is the user's file, to the core.
//
// Everything that crosses the contract is plain data or a byte stream, so the same plugin
// source runs linked into the strata binary or sandboxed as WebAssembly (see Main).
//
// The package imports only the standard library, and nothing that pulls in net/http, so a
// plugin compiled to WebAssembly stays small.
//
// The package is part of strata and under strata's license, the MIT License (the file
// LICENSE of the repository).
package sdk

import (
	"context"
	"fmt"
	"time"
)

// Contract is the version of this contract. A plugin states the version it was written for
// in its manifest. Both sides ignore fields and events they do not know, so the contract can
// grow without breaking plugins that exist.
const Contract = 1

// Plugin is what a network package exports.
type Plugin struct {
	Manifest Manifest
	// Open is called when the network is switched on, and again after its settings
	// changed (the previous Network is closed first). It must not contact anyone yet:
	// asking happens in the Network's methods, under their deadlines. Nor does it draw
	// random bytes or touch what the plugin keeps (Host.Load, Host.Store): linked it runs
	// once, as a file at every call, and what it did would differ between the two.
	Open func(Host) (Network, error)
	// Namers compute the names of a file that depend on more than its bytes, each under one
	// profile. strata runs them when it reads a file, for a plugin that is linked in; a
	// plugin file's are never run. One that has a program of the user's compute the name
	// (Namer.Ask) runs when its network is asked, and only once the user allowed it. See
	// Namer.
	Namers []Namer
}

// Network is one network, switched on. Its methods may be called concurrently; a plugin
// whose servers limit connections queues inside. All text a plugin passes to the core is
// UTF-8: a plugin transcodes what its protocol delivers otherwise.
//
// The core contains a panic in the goroutine it calls a method on. A plugin that starts
// goroutines of its own must contain theirs: an unrecovered panic there ends strata.
//
// A method returns nil when it asked every source it could. What was found is told through
// the Sink, never through the return value. A returned error means the network as a whole
// could not be asked; it wraps one of the Err values where one fits.
type Network interface {
	// Search asks by words. The text reaches the plugin as the user typed it.
	Search(ctx context.Context, q Query, out Sink) error
	// Locate asks who has exactly the bytes of one file. The manifest's Locate list says
	// by which names a network can be asked. The core calls Locate with a File that
	// carries at least one of them, or with none but copies in Known to check again. A
	// network whose manifest lists only Leads is always called so: with the user's links
	// and the copies they led to, and nothing to ask by.
	Locate(ctx context.Context, f File, out Sink) error
	// Check tells whether the settings and logins work, without asking for anything. It
	// traces its conversation and reports sources that fail with Sink.Failed.
	Check(ctx context.Context, out Sink) error
	// Handoff makes the file another program needs to fetch a sighting whose Handoff
	// field is set, for example an NZB. It is only called when the user asks for it.
	Handoff(ctx context.Context, s Sighting) (Document, error)
	// Close ends sessions and releases connections.
	Close() error
}

// Unsupported declines every operation. Embed it in a Network and write only the methods
// the network really offers.
type Unsupported struct{}

func (Unsupported) Search(context.Context, Query, Sink) error { return ErrUnsupported }
func (Unsupported) Locate(context.Context, File, Sink) error  { return ErrUnsupported }
func (Unsupported) Check(context.Context, Sink) error         { return nil }
func (Unsupported) Close() error                              { return nil }
func (Unsupported) Handoff(context.Context, Sighting) (Document, error) {
	return Document{}, ErrUnsupported
}

// Host is everything a plugin may touch. The core implements it and enforces what the
// manifest's Reach allows; tests use the fake in package sdktest.
type Host interface {
	// Settings returns what the user entered for this network, secrets included, and the
	// source rows that are switched on. It is current at every call.
	Settings() Settings
	// Dial opens a TCP connection to "host:port". The Host bounds the attempt itself, and
	// with TLS the handshake: a server that does not answer fails after some seconds as
	// unreachable, whatever ctx allows. A plugin sets no bound of its own here; from the
	// connection on, Conn.SetDeadline is its bound.
	Dial(ctx context.Context, addr string, sec Security) (Conn, error)
	// Fetch performs one HTTP request, following redirects unless the request says not to
	// (Request.NoRedirect). To the service the core names strata and the address of its
	// home in User-Agent, unless the request sets that field.
	Fetch(ctx context.Context, req Request) (*Response, error)
	// LookupTXT returns the text records the domain name system holds for name, one string
	// for each record, in the order they came. A name that has none, or that does not
	// exist, is no error: it returns no record. The manifest's Reach must list the first
	// label of name ("txt:_atproto" for "_atproto.example.org"), and what follows it must
	// be a host's name out on the internet. The Host bounds the lookup itself, as it bounds
	// Dial. Whoever answers such questions for this computer learns the name, as it does
	// when the host of that name is contacted.
	LookupTXT(ctx context.Context, name string) ([]string, error)
	// Packets opens a socket for single packets (UDP), for the networks whose members ask
	// one another so: a table of nodes that is walked, a cache of hosts that is pinged. The
	// socket is not connected to anyone: the plugin sends each packet to an address, which
	// the manifest's Reach must list under "udp:", and hears only those it sent to
	// (PacketConn). It is for asking, and nothing a plugin can do with it makes strata a
	// member that others ask: nobody who was not written to is heard. Opening contacts
	// nobody. A plugin opens one socket inside a call, for everything that call asks, and
	// closes it before the call returns; Open opens none.
	Packets() (PacketConn, error)
	// Now is the time. Plugins must not read the clock any other way.
	Now() time.Time
	// Wait returns nil once d has passed on the Host's clock, or the error of ctx as soon
	// as ctx ends. It is the one way a plugin waits: for a server that counts the lines
	// it is sent, a bot that ignores whoever asks too fast, a hub that wants time between
	// two searches. Plugins must not wait any other way: run as a file, a plugin finds
	// that time.Sleep, a timer and a context's timeout pass at once. A wait is taken from
	// the time its question has, like everything else: a plugin waits as long as a
	// server's rule asks and no longer, and traces what it waits for. In a test nobody
	// waits: the fake moves its clock on by d and tells the test what was waited.
	Wait(ctx context.Context, d time.Duration) error
	// Random fills p with random bytes nobody can predict: fit for a key, a nonce, the
	// mask of a frame, an identity made for one conversation. It never fails and never
	// fills less than p. Plugins must not draw random numbers any other way: only these
	// can a test fix, so that what a plugin sends stays known byte for byte. A plugin run
	// as a file keeps nothing between calls: what one call drew, the next does not know,
	// unless the plugin stored it (Store).
	Random(p []byte)
	// Load returns what the plugin stored under key, and nil where nothing is kept there
	// or what was kept has passed its time. An error means the store could not be read:
	// that is not "nothing kept", and a plugin that would otherwise make a new identity or
	// trust a certificate anew must fail instead. See Store.
	Load(key string) ([]byte, error)
	// Store keeps value under key for this plugin, between calls and between runs of
	// strata, linked and as a file alike: a server's wish for quiet, what was read once
	// and need not be read again, a certificate's fingerprint, an identity that must last.
	// It replaces what was kept under key. until is a moment on the Host's clock from
	// which on the value is gone as if it had never been stored; the zero time keeps it
	// for good. An empty value, or a time that has passed, removes the key.
	//
	// The store is small and the plugin's alone: a key is 1 to StoreKeyLimit bytes of
	// text, a value at most StoreValueLimit bytes, and a plugin keeps at most StoreEntries
	// keys and StoreLimit bytes of keys and values in all. Beyond that Store fails and
	// keeps what was there. It lies in strata's folder beside the logins, is emptied when
	// a plugin file is removed, and is no record: a plugin is right without what it kept,
	// only slower or less polite, except for what it stored for good.
	//
	// Nothing here is a transaction. Two calls that load, change and store one key at the
	// same time leave what the later one stored: keep under one key what must change
	// together, and under keys of their own what belongs to one row, server or post. What
	// only one of two calls may do goes through Claim. A
	// plugin gives everything it does not mean to keep for good a time to end: nothing
	// lists the keys, so what is forgotten is never cleared away otherwise.
	Store(key string, value []byte, until time.Time) error
	// Claim keeps value under key as Store does, but only where nothing is kept there or
	// what was kept has passed its time, and says whether it did. It is the one step of
	// the store that two calls at the same moment cannot both take: of two that claim one
	// key, one is told true and the other false, linked and as a file alike. So a plugin
	// takes turns at a server whose rule counts by the address that asks, whichever call
	// asks (Turn does that for it), and makes only once what must never be made twice. A
	// claim waits for nobody: the call that was told false goes elsewhere or says so. The
	// value must not be empty, and until not have passed; the zero time claims for good.
	// The bounds are Store's.
	Claim(key string, value []byte, until time.Time) (bool, error)
}

// The bounds of what one plugin keeps through Host.Store.
const (
	StoreKeyLimit   = 256      // bytes of one key
	StoreValueLimit = 1 << 20  // bytes of one value
	StoreEntries    = 4096     // keys of one plugin
	StoreLimit      = 32 << 20 // bytes of all keys and values of one plugin
)

// Sink receives what a network reports while it is being asked. It may be called from
// several goroutines.
type Sink interface {
	// Trace records one step of the conversation, written for people: by convention
	// "> " before what strata sent and "< " before what the network answered. A trace
	// never contains a secret: a plugin masks passwords and keys before tracing.
	Trace(line string)
	// Found reports a copy that is there now.
	Found(s Sighting)
	// Gone reports that a copy listed in File.Known is no longer there, because its
	// holder said so (NNTP 430, HTTP 404 or 410). Silence is not Gone.
	Gone(source, locator string)
	// Nothing reports that a source was asked properly and holds no copy: its "no" is
	// proof. A source that merely did not answer, as peers do, is not reported at all;
	// one whose search ended without a find and without a "no" is said with Unsure.
	Nothing(source string)
	// Failed reports that one source could not be asked while others still can.
	Failed(source string, err error)
}

// Unsure reports through out that a source was asked properly and ended without a copy
// and without a "no": a search that found nothing where nobody can say "no", an index
// without a hit, peers that stayed silent to the end. It proves nothing about the file.
// What it says is that the network was asked: where another source, or a link, then
// fails, the network's answer is "not sure", with that failure named, and not the
// failure. source is the row that was asked, or empty for a network without rows and
// for a link. A source that could not be asked is Failed, and one that said "no" Nothing.
//
// It is a function and no method of Sink, so that a Sink written before it still is one.
// The core's sink, a plugin file's and the test kit's take the report; any other lets
// it pass.
func Unsure(out Sink, source string) {
	if taker, ok := out.(interface{ Unsure(source string) }); ok {
		taker.Unsure(source)
	}
}

// Tracef formats a line and traces it.
func Tracef(out Sink, format string, args ...any) {
	out.Trace(fmt.Sprintf(format, args...))
}

// Query is a question by words.
type Query struct {
	Text string `json:"text"`
	// Limit is the most sightings the core will use; 0 leaves the choice to the plugin.
	Limit int `json:"limit,omitempty"`
}

// File is a question by bytes: everything the core may tell a network about one file.
type File struct {
	// Size in bytes; 0 when unknown.
	Size int64 `json:"size,omitempty"`
	// Label is the file's name. A network is told it that lists "label" in Locate, and
	// one that is handed a name its own namer made from the file's name (Namer.UsesLabel):
	// what it asks for may have to say both. It is empty for every other network, and
	// for all when the user chose not to tell names.
	Label string `json:"label,omitempty"`
	// Names are the names of the bytes under the schemes this network can be asked by. A
	// scheme whose names hold under a profile has one name for each profile strata computed
	// (Name.Profile), and none for a file whose bytes were not read since its Namer came,
	// or whose Namer asks a program that did not answer or was not allowed to be asked. A
	// name that is made from the file's name too (Namer.UsesLabel) is left out while the user
	// keeps that name private.
	Names []Name `json:"names,omitempty"`
	// Known lists the copies this network reported before, and links the user supplied
	// (those carry only a Locator). Re-checking them is usually cheaper than searching.
	// A copy that a link led to says so in Sighting.Via. A link is handed back at every
	// survey until the user takes it back, also after its holder said that nothing is
	// there: saying Gone for it again is right. While the user keeps the file's name
	// private, a copy that states a name of a scheme the file is named in from its name
	// (Namer.UsesLabel) is left out, unless a link led to it: asked about again, it would
	// tell that name.
	Known []Sighting `json:"known,omitempty"`
	// Limit is the most sightings the core will use; 0 leaves the choice to the plugin.
	Limit int `json:"limit,omitempty"`
}

// Name returns the value under a scheme, or "" when the file has none. Of a scheme with
// several names, one for each profile, it returns the first: range over Names for all.
func (f File) Name(scheme string) string {
	for _, n := range f.Names {
		if n.Scheme == scheme {
			return n.Value
		}
	}
	return ""
}

// Document is a file handed to another program.
type Document struct {
	Name string `json:"name"` // suggested file name
	Type string `json:"type"` // media type
	Data []byte `json:"data"`
}
