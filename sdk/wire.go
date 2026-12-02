package sdk

// The WebAssembly wire format. A plugin file is a WASI preview 1 command; one run answers
// one operation. The operation is argv[1], the Call arrives as one JSON document on stdin,
// and the plugin writes Events to stdout, one JSON document per line. Exit status 0 means
// the operation returned nil; otherwise the last event carries the error.

// The operations a plugin file answers.
const (
	OpDescribe = "describe" // no Call; one Event with the Manifest; no capabilities granted
	OpSearch   = "search"
	OpLocate   = "locate"
	OpCheck    = "check"
	OpHandoff  = "handoff"
)

// Call is the input of one run.
type Call struct {
	Contract int       `json:"contract"`
	Settings Settings  `json:"settings"`
	Query    *Query    `json:"query,omitempty"`    // for search
	File     *File     `json:"file,omitempty"`     // for locate
	Sighting *Sighting `json:"sighting,omitempty"` // for handoff
}

// Event is one line of output. Exactly one field is set.
type Event struct {
	Trace    *string      `json:"trace,omitempty"`
	Found    *Sighting    `json:"found,omitempty"`
	Gone     *SourceEvent `json:"gone,omitempty"`
	Nothing  *SourceEvent `json:"nothing,omitempty"`
	Failed   *SourceEvent `json:"failed,omitempty"`
	Unsure   *SourceEvent `json:"unsure,omitempty"`
	Manifest *Manifest    `json:"manifest,omitempty"`
	Document *Document    `json:"document,omitempty"`
	Error    *WireError   `json:"error,omitempty"`
}

// SourceEvent is what Gone, Nothing, Failed and Unsure carry over the wire.
type SourceEvent struct {
	Source  string     `json:"source,omitempty"`
	Locator string     `json:"locator,omitempty"` // Gone
	Error   *WireError `json:"error,omitempty"`   // Failed
}

// DialRequest is what the "dial" import takes, as JSON.
type DialRequest struct {
	Addr     string   `json:"addr"`
	Security Security `json:"security"`
}

// ResponseHead is what the "head" import returns for a fetched response, as JSON.
type ResponseHead struct {
	Status int    `json:"status"`
	Header Header `json:"header"`
	URL    string `json:"url"`
}

// PacketSender is the most bytes the address of a packet's sender takes as text, as the
// "begin_receive" import hands it over before the packet: one byte with its length, the
// address ("ip:port"), then the packet.
const PacketSender = 64
