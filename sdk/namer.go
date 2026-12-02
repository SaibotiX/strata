package sdk

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
)

// Namer computes one name of a file from its bytes: its name under one scheme and one
// profile. A plugin brings a namer for a scheme whose names depend on more than the bytes:
// on how a file is cut into blocks, how the blocks are linked, which version of a format is
// written. Such settings, fixed for good and given an id, are a profile. A scheme needs one
// namer for each profile worth asking by: the settings most copies out there were made with.
//
// strata runs every namer when a file's bytes are read, in the same single read that gives
// the file its other names, and keeps the name with the file. A network then gets it in
// File.Names like any other name, when its manifest lists the scheme in Locate; and a copy
// whose sighting states that value under that scheme is the file (Name.Profile says why a
// different value proves nothing).
//
// A namer is computation and nothing else. It has no Host: it contacts nobody, reads no
// setting and no clock, and gives the same bytes the same name on every computer, for good
// (the same bytes under the same file name, where it declares UsesLabel).
// What it reads must not leave it, except as the name. It runs on a goroutine of its own
// beside the other namers; a panic there is contained and costs the file that one name.
//
// Namers run only in a plugin that is linked into strata. A plugin file has none: it would
// read every byte of the user's files and could pass what it read to its own Locate, which
// talks to the network. Built as a file, the same plugin is handed only the names the core
// and the linked plugins computed, and must be right with those.
//
// One kind of namer is more than computation: one that has the name computed by a program
// of the user's own, because nothing else can compute it. It sets Ask in place of New, and
// what holds for it instead stands there.
type Namer struct {
	// Scheme is the id of the naming scheme: lower-case letters, digits and underscores,
	// as a manifest's Locate lists it and a sighting's Names state it. It is not one of the
	// schemes strata computes itself, whose names depend on the bytes alone.
	Scheme string
	// Profile is the id of the settings the name holds under: lower-case letters, digits
	// and hyphens, by the name the network's own people use where they have one
	// ("unixfs-v1-2025"). Scheme and profile identify the namer for good: what it computes
	// for some bytes never changes. Other settings are another profile, with another id.
	Profile string
	// Label is what people call the name, in a few words that tell the profiles of one
	// scheme apart.
	Label string
	// UsesLabel says the name depends on the file's name as well as on its bytes, as the
	// infohash of a torrent does, which is made from both. Only such a namer is told the
	// file's name (Subject.Label). Three things follow, and a plugin is right with each:
	//
	//   - The name is a guess at what a copy is called out there: it holds for a copy that
	//     was given the same file name. The same bytes under the same file name have the
	//     same name on every computer, for good.
	//   - The name leaves the computer only where the file's name may: a network gets it in
	//     File.Names while the user lets that file's name be told, and not otherwise.
	//   - A file that is added again under another name gets its names anew, and those
	//     made from the earlier file name are dropped.
	UsesLabel bool
	// New starts naming one file. It is called once for each file, and the Naming it
	// returns is used once. A namer sets New or Ask, never both.
	New func(Subject) Naming
	// Ask, set in place of New, has the name computed by a program of the user's own that
	// the plugin reaches through its Host, where only that program can compute it: the key
	// a Hyphanet node gives a file follows from how that node compresses, cuts and encrypts
	// it. bytes holds exactly about.Size bytes, the file's; trace records one step of the
	// conversation for people, as Sink.Trace does. Ask hands the bytes over, returns the
	// name as Naming.Sum would, and for the same bytes (under the same file name, where it
	// declares UsesLabel) it returns the same name at every computer, for good: whatever
	// the program could do otherwise, the plugin fixes in what it sends, and that is the
	// profile. In four things such a namer differs from every other:
	//
	//   - The file's bytes leave strata, so the user must allow it. Grant names the
	//     switch, and while that is off Ask is not called. What the program does with the
	//     bytes is the plugin's to know and to say there. Nothing but the bytes, their
	//     number and, with UsesLabel, the file's name is the plugin's to hand over.
	//   - It runs when its network is asked about a file that lacks the name, before
	//     Locate and inside the time that question may take (Manifest.Patience), on the
	//     Host of its plugin; not when the file is added. strata reads the file again
	//     where it was added from: a file that came through the browser, or no longer
	//     lies there unchanged, is not handed over and gets no such name.
	//   - It can fail: the program is not running, refuses, or takes too long. Ask then
	//     returns an error that says so in words for people, wrapping one of the Err
	//     values where one fits. The file is then asked about without the name; where
	//     there is nothing else to ask the network by, that error is the network's answer.
	//     The next question about the file asks again. A name is kept only if Ask read
	//     bytes to its end and what it read was still the file.
	//   - Once a file has the name it is not asked for again: it is kept with the file
	//     and shown with its other names.
	//
	// Like New it never runs in a plugin file. Ask may be called for several files at once.
	Ask func(ctx context.Context, h Host, about Subject, bytes io.Reader, trace func(line string)) ([]byte, error)
	// Grant is the key of a Toggle among the manifest's Settings: the switch with which
	// the user allows Ask. It starts off (its Default is not "true"), and its Label and
	// Help say, in the plugin's words, to whom the file is handed and what follows from
	// that. A namer with Ask names one; no other namer does.
	Grant string
	// Text, when set, writes a name of this namer the way its network writes it, for
	// people to read and copy: where the passport is shown, that text stands beside the
	// hexadecimal value. It is pure computation, like the namer.
	Text func(Name) string
	// TextUnder, set in place of Text by a namer that declares UsesLabel, writes the name
	// together with the file's name it was made from, where the network writes the two as
	// one: a Hyphanet key under a file's name is asked for as the key, a slash and that
	// name, and the key alone leads nowhere. label is the file's name as Subject.Label
	// told it. It returns "" where the two cannot be written together. Like Text it is
	// pure computation, and what it writes is shown to the user and to nobody else.
	TextUnder func(n Name, label string) string
}

// Subject is what a namer is told about a file before its bytes arrive.
type Subject struct {
	// Size is the number of bytes that will be written, exactly.
	Size int64
	// Label is the file's name without its folder, as File.Label tells it to a network, in
	// UTF-8. Only a namer that declares UsesLabel is told it; every other finds it empty,
	// so that a name made from the bytes alone cannot carry the file's name out.
	Label string
}

// Naming is one run of a Namer over one file. It is written at most Subject.Size bytes and
// asked for the name only once exactly that many were written. A file that turns out shorter
// or longer changed while it was read: it gets no name from anybody, and its run is dropped
// unasked. So a run need not know what to do with other bytes than it was told.
type Naming interface {
	// Write receives the file's bytes in order, in pieces of any length. It takes all of
	// p, never fails, and keeps no reference to p: the caller overwrites it.
	io.Writer
	// Sum returns the name once every byte was written: its raw bytes, at least one and
	// at most NameLimit, as Name.Bytes returns them later. Every file has a name, the
	// empty one too: a scheme without a name for some bytes is not a namer's. A name must
	// resist the search for other bytes with the same name, as a cryptographic hash does:
	// where a copy states it, the core takes that as proof that the copy is the file.
	Sum() []byte
}

// NameLimit is the most bytes a name computed by a Namer may have. A longer one is dropped.
const NameLimit = 128

// Validate reports everything that is wrong with what a namer declares.
func (n Namer) Validate() error {
	var problems []error
	bad := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf("namer %s/%s: "+format, append([]any{n.Scheme, n.Profile}, args...)...))
	}
	if !keyPattern.MatchString(n.Scheme) {
		bad("the scheme must be lower-case letters, digits and underscores, starting with a letter")
	}
	if !idPattern.MatchString(n.Profile) {
		bad("the profile must be lower-case letters, digits and hyphens, starting with a letter")
	}
	if n.Label == "" {
		bad("it has no label")
	}
	switch {
	case n.New == nil && n.Ask == nil:
		bad("it has neither a New nor an Ask function")
	case n.New != nil && n.Ask != nil:
		bad("it has a New and an Ask function, and a name is computed one way")
	case n.Ask != nil && n.Grant == "":
		bad("it hands the file's bytes to another program (Ask) and names no setting with which the user allows that (Grant)")
	case n.Ask == nil && n.Grant != "":
		bad("it names a setting the user allows it with (Grant), but hands the file to nobody: only a namer with Ask does")
	}
	switch {
	case n.TextUnder != nil && !n.UsesLabel:
		bad("it writes its name together with the file's name (TextUnder), but is not told that name: only a namer that declares UsesLabel is")
	case n.TextUnder != nil && n.Text != nil:
		bad("it has a Text and a TextUnder function, and a name is written one way")
	}
	return errors.Join(problems...)
}

// Validate reports everything that is wrong with a plugin before any of its code runs: with
// its manifest, with its namers, and a missing Open.
func (p Plugin) Validate() error {
	problems := []error{p.Manifest.Validate()}
	if p.Open == nil {
		problems = append(problems, errors.New("it has no Open function"))
	}
	seen := map[[2]string]bool{}
	for _, n := range p.Namers {
		problems = append(problems, n.Validate())
		if id := [2]string{n.Scheme, n.Profile}; seen[id] {
			problems = append(problems, fmt.Errorf("namer %s/%s is listed twice", n.Scheme, n.Profile))
		} else {
			seen[id] = true
		}
		if n.Ask == nil || n.Grant == "" {
			continue
		}
		if !slices.Contains(p.Manifest.Locate, n.Scheme) {
			problems = append(problems, fmt.Errorf("namer %s/%s: the manifest's Locate does not list %q, so the file would be handed over for a name the network is never asked by", n.Scheme, n.Profile, n.Scheme))
		}
		switch grant := p.Manifest.setting(n.Grant); {
		case grant == nil:
			problems = append(problems, fmt.Errorf("namer %s/%s: the manifest's settings have no field %q for the user to allow it with", n.Scheme, n.Profile, n.Grant))
		case grant.Kind != Toggle || grant.Default == "true":
			problems = append(problems, fmt.Errorf("namer %s/%s: the setting %q must be a toggle that starts off: the user allows it, nobody else", n.Scheme, n.Profile, n.Grant))
		case grant.Help == "":
			problems = append(problems, fmt.Errorf("namer %s/%s: the setting %q needs a sentence of help that says to whom the file is handed", n.Scheme, n.Profile, n.Grant))
		}
	}
	return errors.Join(problems...)
}

// AsFile returns the manifest the plugin shows when it is built as a file, which is what
// Main describes it with. A file's namers never run, so the switch with which the user
// would allow one of them (Namer.Grant) is left out: shown there, it would promise a
// hand-over that does not happen. Everything else is the plugin's manifest as it stands.
func (p Plugin) AsFile() Manifest {
	m := p.Manifest
	m.Settings = nil
	for _, field := range p.Manifest.Settings {
		if !slices.ContainsFunc(p.Namers, func(n Namer) bool { return n.Grant == field.Key }) {
			m.Settings = append(m.Settings, field)
		}
	}
	return m
}

// setting returns the field of the network as a whole with the given key, or nil.
func (m Manifest) setting(key string) *Field {
	for i := range m.Settings {
		if m.Settings[i].Key == key {
			return &m.Settings[i]
		}
	}
	return nil
}
