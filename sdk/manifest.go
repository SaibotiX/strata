package sdk

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Manifest describes a network before any of its code runs. The interface, the settings
// and login forms, the opt-out switch, the scheduler and the sandbox grants are all derived
// from it, so that adding a network changes nothing outside the network's own folder.
type Manifest struct {
	// Contract is the contract version the plugin was written for.
	Contract int `json:"contract"`
	// ID is the stable identifier: lower-case letters, digits and hyphens. It names the
	// network in settings, the ledger and locators, and must never change.
	ID string `json:"id"`
	// Version is the plugin's own version, for people.
	Version string `json:"version"`
	// Name is what people call the network.
	Name string `json:"name"`
	// Born is the year the network appeared; networks are shown oldest at the bottom.
	Born int `json:"born"`
	// Summary says in one sentence what the network is.
	Summary string `json:"summary"`
	// Exposure says in one sentence who learns what when the user asks here.
	Exposure string `json:"exposure"`
	// Search says the network can be asked by words.
	Search bool `json:"search,omitempty"`
	// Locate lists what the network can be asked by for exact bytes: name schemes such
	// as "sha256" or "ed2k", and Label for file name and size. List only names that find
	// a copy; names that merely confirm one belong in sightings. Empty: it cannot be asked
	// by any name. With Leads it is a network all the same: it is asked about a file
	// through the links the user gave that file, and through nothing else.
	Locate []string `json:"locate,omitempty"`
	// Leads lists the URI schemes of links the network can check, such as "https". A
	// link the user supplies for a file reaches every such network in File.Known. A
	// network that lists Leads writes Locate, also where it lists nothing to locate by.
	Leads []string `json:"leads,omitempty"`
	// BareLeads lists how a link of this network begins where people write it without a
	// scheme, as Hyphanet's keys are written and shown ("CHK@", "USK@"). A text the user
	// gives as a link that names no scheme and begins with one of these, as it is
	// written here, is taken as a link of the first scheme in Leads: where that is
	// "freenet", "CHK@…" is kept, shown and handed over as "freenet:CHK@…". So is such
	// a text behind a web address at this computer, which is how a browser shows a link
	// at the pages of the user's own program ("http://127.0.0.1:8888/CHK@…"): what is
	// kept is the link without that address.
	BareLeads []string `json:"bare_leads,omitempty"`
	// SharesLeads says that checking a link tells it to someone other than the host the
	// link names, as asking an archive about an address does. A link can carry a secret,
	// so such a network is handed only the links the user allowed to be passed on.
	SharesLeads bool `json:"shares_leads,omitempty"`
	// Settings are the fields of the network as a whole.
	Settings []Field `json:"settings,omitempty"`
	// Sources are the kinds of source the user can add rows of: servers, indexers, hubs.
	Sources []SourceKind `json:"sources,omitempty"`
	// SourceWords names, for people, the sources a network reports under that are no rows:
	// a word of the plugin's own for a way of asking that leads to no server a row names,
	// as a table of nodes that is walked ("dht"). The key is the word as the plugin
	// reports it (Sighting.Source, Sink.Failed) and keeps it for good; the value is what
	// people read in its place ("BitTorrent's DHT"). A row's id is no word here.
	SourceWords map[string]string `json:"source_words,omitempty"`
	// NeedsSource says the network is asked through its sources alone: while no row of
	// any kind is switched on, it cannot be asked and is not called. A network that needs
	// a row of one particular kind says so with SourceKind.Required instead.
	NeedsSource bool `json:"needs_source,omitempty"`
	// Reach lists everything the plugin may contact; see ParseReach.
	Reach []string `json:"reach,omitempty"`
	// Pace tells the scheduler how gently this network wants to be asked.
	Pace Pace `json:"pace,omitzero"`
	// Patience is how many seconds one question, by words or about a file, may take here;
	// 0 leaves it at DefaultPatience. It is for a network whose answer is slow by its
	// nature, as where the only way to ask is to have a file fetched: the core ends the
	// question when the time is over, what was reported until then stands, and the network
	// ends as one that did not answer in time. The other networks of a survey do not wait
	// for it: each one's answer is shown and booked when that network ends. Check and
	// Handoff keep DefaultPatience. At most MaxPatience.
	Patience int `json:"patience_s,omitempty"`
}

// How long one call into a network may take.
const (
	// DefaultPatience bounds Check and Handoff at every network, and Search and Locate at
	// one whose manifest names no patience of its own.
	DefaultPatience = 45 * time.Second
	// MaxPatience is the most a manifest may name for Search and Locate.
	MaxPatience = 30 * time.Minute
)

// Deadline returns how long one question, by words or about a file, may take at this
// network: the patience its manifest names, or DefaultPatience.
func (m Manifest) Deadline() time.Duration {
	if m.Patience <= 0 {
		return DefaultPatience
	}
	return time.Duration(m.Patience) * time.Second
}

// Field is one entry of a settings form.
type Field struct {
	Key   string    `json:"key"`
	Label string    `json:"label"`
	Kind  FieldKind `json:"kind"`
	// Default is the value an untouched field has. Toggles hold "true" or "false".
	Default string `json:"default,omitempty"`
	// Help is one sentence shown under the field.
	Help string `json:"help,omitempty"`
	// Required marks a field without which the network or source cannot be asked.
	Required bool `json:"required,omitempty"`
}

// FieldKind is the kind of value a Field holds.
type FieldKind string

const (
	Text   FieldKind = "text"
	Number FieldKind = "number"
	Toggle FieldKind = "toggle"
	// Secret is a password or key: stored apart from other settings, never shown again
	// and never sent to the interface.
	Secret FieldKind = "secret"
)

// SourceKind is one kind of source a network is asked through. The user keeps zero or more
// rows of each kind, every row with its own values, secrets and switch.
//
// Rows of a kind are told apart by what the user must enter, such as an address. A kind
// without a required field therefore describes one service: its default rows can be
// switched on and off, and no row can be added.
type SourceKind struct {
	Kind    string  `json:"kind"`              // stable identifier, e.g. "server"
	Name    string  `json:"name"`              // for people, e.g. "News server"
	Summary string  `json:"summary,omitempty"` // one sentence of help
	Fields  []Field `json:"fields"`
	// Required says the network cannot be asked without at least one row of this kind.
	Required bool `json:"required,omitempty"`
	// Defaults are rows that exist from the start; the user can switch each one off, or
	// on if it starts off. Their IDs are chosen by the plugin and must never change.
	Defaults []Source `json:"defaults,omitempty"`
}

// Pace tells the scheduler how gently a network wants to be asked.
type Pace struct {
	// PerHour is the most surveys an hour the scheduler may run here while the user is
	// away; 0 leaves it to the core. It does not bound what the user asks for.
	PerHour int `json:"per_hour,omitempty"`
	// Unattended says the network may be asked while the user is not there. Networks
	// whose rules forbid automation, or whose only probe is a retrieval, leave it false.
	Unattended bool `json:"unattended,omitempty"`
}

// Settings is what the user entered for one network.
type Settings struct {
	// Values holds the network's own fields, defaults filled in.
	Values map[string]string `json:"values,omitempty"`
	// Sources holds the rows that are switched on, defaults filled in.
	Sources []Source `json:"sources,omitempty"`
}

// Of returns the rows of one kind.
func (s Settings) Of(kind string) []Source {
	var rows []Source
	for _, row := range s.Sources {
		if row.Kind == kind {
			rows = append(rows, row)
		}
	}
	return rows
}

// Source is one row: one server, indexer or hub the network is asked through.
type Source struct {
	// ID identifies the row for good; sightings and outcomes refer to it.
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Name is what people call the row.
	Name   string            `json:"name"`
	Values map[string]string `json:"values,omitempty"`
	// Off, in a manifest's default rows, makes the row start switched off: it is offered
	// to the user, who switches it on with one click. A plugin never sees a row that is
	// off, so in Settings this is always false.
	Off bool `json:"off,omitempty"`
}

var (
	idPattern     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	keyPattern    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	schemePattern = regexp.MustCompile(`^[a-z][a-z0-9+.-]{0,31}$`)
	numberPattern = regexp.MustCompile(`^-?[0-9]+$`)
	barePattern   = regexp.MustCompile(`^[!-9;-~]{1,16}$`)
)

// maxBareLeads is the most beginnings of a link without a scheme one network may list.
const maxBareLeads = 8

// Validate reports everything that is wrong with a manifest, so that a broken plugin is
// refused when it is registered and not when it is first asked.
func (m Manifest) Validate() error {
	var problems []error
	bad := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}
	if m.Contract < 1 || m.Contract > Contract {
		bad("contract %d is not supported (this strata speaks 1 to %d)", m.Contract, Contract)
	}
	if !idPattern.MatchString(m.ID) {
		bad("id %q must be lower-case letters, digits and hyphens, starting with a letter", m.ID)
	}
	if m.Name == "" || m.Summary == "" || m.Exposure == "" {
		bad("name, summary and exposure must all be filled in")
	}
	if m.Born < 1960 {
		bad("born %d is not the year a network appeared", m.Born)
	}
	if !m.Search && len(m.Locate) == 0 && len(m.Leads) == 0 {
		bad("the network can neither be searched nor asked for bytes, and checks no kind of link")
	}
	for _, scheme := range m.Locate {
		if !keyPattern.MatchString(scheme) {
			bad("locate entry %q is not a scheme id", scheme)
		}
	}
	for _, scheme := range m.Leads {
		if !schemePattern.MatchString(scheme) {
			bad("leads entry %q is not a URI scheme", scheme)
		}
	}
	if len(m.BareLeads) > 0 && len(m.Leads) == 0 {
		bad("the network says how its links begin without a scheme, but lists no kind of link it can check")
	}
	if len(m.BareLeads) > maxBareLeads {
		bad("%d beginnings of a link without a scheme are listed, more than the %d a network may list", len(m.BareLeads), maxBareLeads)
	}
	for _, start := range m.BareLeads {
		if !barePattern.MatchString(start) {
			bad("bare_leads entry %q is not how a link can begin: 1 to 16 visible ASCII characters without a colon", start)
		}
	}
	if m.NeedsSource && len(m.Sources) == 0 {
		bad("the network says it is asked through its sources, but lists no kind of source")
	}
	if m.SharesLeads && len(m.Leads) == 0 {
		bad("the network says it passes links on, but lists no kind of link it can check")
	}
	checkFields := func(where string, fields []Field) {
		seen := map[string]bool{}
		for _, f := range fields {
			switch {
			case !keyPattern.MatchString(f.Key):
				bad("%s: field key %q must be lower-case letters, digits and underscores", where, f.Key)
			case seen[f.Key]:
				bad("%s: field key %q is used twice", where, f.Key)
			case f.Label == "":
				bad("%s: field %q has no label", where, f.Key)
			}
			seen[f.Key] = true
			switch f.Kind {
			case Text, Number, Toggle, Secret:
			default:
				bad("%s: field %q has unknown kind %q", where, f.Key, f.Kind)
			}
			if f.Kind == Secret && f.Default != "" {
				bad("%s: secret field %q must not have a default", where, f.Key)
			}
			if f.Kind == Number && f.Default != "" && !numberPattern.MatchString(f.Default) {
				bad("%s: the default of number field %q is %q, which is not a whole number", where, f.Key, f.Default)
			}
		}
	}
	if m.Pace.PerHour < 0 {
		bad("pace: %d surveys an hour is negative", m.Pace.PerHour)
	}
	if most := int(MaxPatience / time.Second); m.Patience < 0 || m.Patience > most {
		bad("patience: %d seconds is not a time from 0 to %d (0 leaves it at %d)", m.Patience, most, int(DefaultPatience/time.Second))
	}
	checkFields("settings", m.Settings)
	kinds := map[string]bool{}
	rows := map[string]bool{}
	for _, k := range m.Sources {
		where := "source kind " + k.Kind
		if !keyPattern.MatchString(k.Kind) || kinds[k.Kind] {
			bad("source kind %q must be a unique lower-case identifier", k.Kind)
		}
		kinds[k.Kind] = true
		if k.Name == "" {
			bad("%s has no name", where)
		}
		checkFields(where, k.Fields)
		for _, row := range k.Defaults {
			if !idPattern.MatchString(row.ID) || rows[row.ID] {
				bad("%s: default row id %q must be a unique lower-case identifier", where, row.ID)
			}
			rows[row.ID] = true
			if row.Kind != k.Kind || row.Name == "" {
				bad("%s: default row %q needs this kind and a name", where, row.ID)
			}
			for _, f := range k.Fields {
				if _, given := row.Values[f.Key]; f.Required && !given && f.Default == "" {
					bad("%s: default row %q lacks the required field %q", where, row.ID, f.Key)
				}
			}
			for key := range row.Values {
				if !m.hasField(k.Kind, key) {
					bad("%s: default row %q sets %q, which is not a field of this kind", where, row.ID, key)
				}
			}
		}
	}
	for word, name := range m.SourceWords {
		switch {
		case !idPattern.MatchString(word):
			bad("source word %q must be a lower-case identifier", word)
		case rows[word]:
			bad("source word %q is the id of a default row", word)
		case name == "" || len(name) > 80 || strings.ContainsAny(name, "\r\n\t"):
			bad("source word %q needs a name for people: one line of at most 80 bytes", word)
		}
	}
	for _, entry := range m.Reach {
		rule, err := ParseReach(entry)
		if err != nil {
			bad("%w", err)
			continue
		}
		if rule.Kind == ReachSetting && !m.hasField(rule.SourceKind, rule.Field) {
			bad("reach entry %q names a setting the manifest does not have", entry)
		}
	}
	return errors.Join(problems...)
}

func (m Manifest) hasField(sourceKind, key string) bool {
	fields := m.Settings
	if sourceKind != "" {
		fields = nil
		for _, k := range m.Sources {
			if k.Kind == sourceKind {
				fields = k.Fields
			}
		}
	}
	for _, f := range fields {
		if f.Key == key {
			return true
		}
	}
	return false
}

// Kind returns the source kind with the given identifier.
func (m Manifest) Kind(kind string) (SourceKind, bool) {
	for _, k := range m.Sources {
		if k.Kind == kind {
			return k, true
		}
	}
	return SourceKind{}, false
}
