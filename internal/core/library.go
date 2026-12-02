package core

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/SaibotiX/strata/internal/engine"
	"github.com/SaibotiX/strata/internal/ledger"
	"github.com/SaibotiX/strata/internal/passport"
	"github.com/SaibotiX/strata/sdk"
)

// Passport computes every name of size bytes read from r, a file called label, without
// storing anything: the names that depend on the bytes alone, and those the linked networks
// bring namers for. Of these some depend on the file's name too.
func (c *Core) Passport(ctx context.Context, r io.Reader, size int64, label string) (passport.Passport, error) {
	return c.compute(ctx, r, size, append(passport.Pure(), c.brought(label)...))
}

// compute reads the bytes once for the given namers. A plugin's namer that broke costs the
// passport its one name, and is reported as a problem in the background.
func (c *Core) compute(ctx context.Context, r io.Reader, size int64, namers []passport.Namer) (passport.Passport, error) {
	p, err := passport.Compute(ctx, r, size, namers)
	for _, fault := range p.Faults {
		c.problem(fault)
	}
	return p, err
}

// brought returns the namers the linked networks bring, oldest network first, to name a
// file called label.
func (c *Core) brought(label string) []passport.Namer {
	var namers []passport.Namer
	for _, n := range c.all() {
		for _, namer := range n.plugin.Namers {
			if namer.New != nil { // one that asks a program runs when its network is asked (asked.go)
				namers = append(namers, passport.Brought(namer, label))
			}
		}
	}
	return namers
}

// AddFile computes the passport of size bytes read from r and puts the file into the
// library under label. path is where the file lives, or "" when it came through the browser.
// The bytes are only read, never kept.
func (c *Core) AddFile(ctx context.Context, r io.Reader, size int64, label, path string) (ledger.File, error) {
	label = strings.TrimSpace(filepath.Base(strings.ReplaceAll(label, "\\", "/")))
	if label == "" || label == "." || label == "/" {
		return ledger.File{}, fmt.Errorf("%w: the file needs a name", ErrInvalid)
	}
	if size == 0 {
		return ledger.File{}, fmt.Errorf("%w: an empty file has no bytes to look for", ErrInvalid)
	}
	p, err := c.Passport(ctx, r, size, label)
	if err != nil {
		return ledger.File{}, err
	}
	f := ledger.File{ID: p.Name("sha256"), Size: p.Size, Label: label, Path: path, ByName: true, AddedAt: c.now(), Names: p.Names}
	if old, err := c.ledger.File(f.ID); err == nil {
		f.Names = append(f.Names, c.asked(old, label)...)
	}
	if _, err := c.ledger.AddFile(f); err != nil {
		return ledger.File{}, err
	}
	return c.ledger.File(f.ID)
}

// AddPath puts a file from this computer into the library.
func (c *Core) AddPath(ctx context.Context, path string) (ledger.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return ledger.File{}, fmt.Errorf("%w: %q is not a path", ErrInvalid, path)
	}
	f, err := os.Open(abs)
	if err != nil {
		return ledger.File{}, fmt.Errorf("%w: %s cannot be opened (%v)", ErrInvalid, abs, reason(err))
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return ledger.File{}, fmt.Errorf("%w: %s cannot be read (%v)", ErrInvalid, abs, reason(err))
	}
	if !info.Mode().IsRegular() {
		return ledger.File{}, fmt.Errorf("%w: %s is not a file", ErrInvalid, abs)
	}
	return c.AddFile(ctx, f, info.Size(), info.Name(), abs)
}

// reason shortens a file system error to its cause.
func reason(err error) error {
	if pe, ok := err.(*os.PathError); ok {
		return pe.Err
	}
	return err
}

// Standing is where one network stands on one file.
type Standing struct {
	Network string `json:"network"`
	// Evidence is the latest evidence: found, nothing, or empty when there never was any.
	Evidence engine.Outcome `json:"evidence,omitempty"`
	// Since is when the current run of that evidence began, and Checked when it was
	// last confirmed.
	Since   time.Time `json:"since,omitzero"`
	Checked time.Time `json:"checked,omitzero"`
	// Attempt is the latest survey, whatever came of it.
	Attempt *ledger.Attempt `json:"attempt,omitempty"`
}

// FileView is a library file with where every network stands on it.
type FileView struct {
	ledger.File
	Standings []Standing `json:"standings"`
}

// Files returns the library, newest first.
func (c *Core) Files() ([]FileView, error) {
	files, err := c.ledger.Files()
	if err != nil {
		return nil, err
	}
	views := make([]FileView, 0, len(files))
	for _, f := range files {
		standings, _, err := c.standings(f.ID)
		if err != nil {
			return nil, err
		}
		views = append(views, FileView{File: f, Standings: standings})
	}
	return views, nil
}

func (c *Core) standings(fileID string) ([]Standing, []ledger.Span, error) {
	spans, err := c.ledger.Timeline(fileID)
	if err != nil {
		return nil, nil, err
	}
	attempts, err := c.ledger.Attempts(fileID)
	if err != nil {
		return nil, nil, err
	}
	byNetwork := map[string]*Standing{}
	var order []string
	at := func(network string) *Standing {
		if byNetwork[network] == nil {
			byNetwork[network] = &Standing{Network: network}
			order = append(order, network)
		}
		return byNetwork[network]
	}
	for _, s := range spans { // oldest first, so the last span of a network wins
		st := at(s.Network)
		st.Evidence, st.Since, st.Checked = s.Outcome, s.FirstAt, s.LastAt
	}
	for i := range attempts {
		at(attempts[i].Network).Attempt = &attempts[i]
	}
	standings := make([]Standing, 0, len(order))
	for _, network := range order {
		standings = append(standings, *byNetwork[network])
	}
	return standings, spans, nil
}

// NameView is one name of a file with the forms networks write it in.
type NameView struct {
	Scheme string `json:"scheme"`
	// Profile is the id of the settings the name holds under; empty for a name that
	// depends on the bytes alone.
	Profile string          `json:"profile,omitempty"`
	Label   string          `json:"label"`
	Value   string          `json:"value"`
	Forms   []passport.Form `json:"forms,omitempty"`
}

// NameViews says what people call each name and how the networks write it. size and label
// are the file's: some forms carry them.
func (c *Core) NameViews(names []sdk.Name, size int64, label string) []NameView {
	type id struct{ scheme, profile string }
	type namer struct {
		label, network string
		brought        sdk.Namer
	}
	known := map[id]namer{}
	for _, pure := range passport.Pure() {
		known[id{pure.Scheme(), ""}] = namer{label: pure.Label()}
	}
	for _, n := range c.all() {
		for _, brought := range n.plugin.Namers {
			known[id{brought.Scheme, brought.Profile}] = namer{brought.Label, n.plugin.Manifest.Name, brought}
		}
	}
	views := make([]NameView, 0, len(names))
	for _, n := range names {
		by := known[id{n.Scheme, n.Profile}]
		view := NameView{Scheme: n.Scheme, Profile: n.Profile, Label: by.label, Value: n.Value}
		if view.Label == "" { // its namer is gone; the name is still the file's
			view.Label = strings.TrimSuffix(n.Scheme+", "+n.Profile, ", ")
		}
		if n.Profile == "" {
			view.Forms = passport.Forms(n.Scheme, n.Value, size, label)
		} else if text := written(by.brought, n, label); text != "" {
			view.Forms = []passport.Form{{Where: by.network, Text: text}}
		}
		views = append(views, view)
	}
	return views
}

// written asks a plugin how its network writes a name: by itself, or together with the
// file's name where the name was made from that (sdk.Namer.TextUnder). A namer without
// such a form, or whose code breaks there, has none to show.
func written(by sdk.Namer, n sdk.Name, label string) (form string) {
	defer func() {
		if recover() != nil {
			form = ""
		}
	}()
	switch {
	case by.TextUnder != nil && by.UsesLabel && label != "":
		return by.TextUnder(n, label)
	case by.Text != nil:
		return by.Text(n)
	}
	return ""
}

// FileDetail is everything strata knows about one library file.
type FileDetail struct {
	ledger.File
	Passport []NameView `json:"passport"`
	// Lacks lists, by what people call them, the names a linked network could compute
	// and this file does not have: its bytes were not read since that network's namer came.
	// A name that a program of the user's computes is not among them: reading the file
	// again does not give it.
	Lacks     []string      `json:"lacks"`
	Magnet    string        `json:"magnet"`
	Leads     []LeadView    `json:"leads"`
	Standings []Standing    `json:"standings"`
	Timeline  []ledger.Span `json:"timeline"`
	Copies    []CopyView    `json:"copies"`
}

// CopyView is a copy on record with what people call the source row that showed it: empty
// where the network named no source, or the row is no longer there.
type CopyView struct {
	ledger.Copy
	SourceName string `json:"source_name,omitempty"`
}

// LeadView is a link the user gave for a file, with who learns it.
type LeadView struct {
	ledger.Lead
	// Told lists the networks that are handed the link when the file is surveyed.
	Told []string `json:"told"`
	// Withheld lists the networks that could check the link but would tell it to someone
	// other than its own host, which the user has not allowed for this link.
	Withheld []string `json:"withheld"`
}

// File returns everything strata knows about one library file.
func (c *Core) File(id string) (FileDetail, error) {
	f, err := c.ledger.File(id)
	if err != nil {
		return FileDetail{}, err
	}
	d := FileDetail{File: f, Lacks: []string{}, Leads: []LeadView{}, Timeline: []ledger.Span{}, Copies: []CopyView{}}
	for _, namer := range c.lacking(f) {
		d.Lacks = append(d.Lacks, namer.Label)
	}
	leads, err := c.ledger.Leads(id)
	if err != nil {
		return FileDetail{}, err
	}
	for _, lead := range leads {
		d.Leads = append(d.Leads, c.leadView(lead))
	}
	d.Passport = c.NameViews(f.Names, f.Size, f.Label)
	d.Magnet = passport.Magnet(passport.Passport{Size: f.Size, Names: f.Names}, f.Label)
	var spans []ledger.Span
	if d.Standings, spans, err = c.standings(id); err != nil {
		return FileDetail{}, err
	}
	if spans != nil {
		d.Timeline = spans
	}
	copies, err := c.ledger.Copies(id)
	if err != nil {
		return FileDetail{}, err
	}
	names := map[string]map[string]string{} // network -> source row id -> its name
	for _, cp := range copies {
		cp.Sighting.Memo = "" // the memo is the plugin's business, not the reader's
		rowNames, read := names[cp.Network]
		if n, err := c.network(cp.Network); !read && err == nil {
			rowNames = map[string]string{}
			cfg, secrets := c.store.Config().Networks[cp.Network], c.store.Secrets(cp.Network)
			for _, r := range rows(n.plugin.Manifest, cfg, secrets) {
				rowNames[r.ID] = r.Name
			}
			names[cp.Network] = rowNames
		}
		d.Copies = append(d.Copies, CopyView{Copy: cp, SourceName: rowNames[cp.Sighting.Source]})
	}
	return d, nil
}

// RemoveFile takes a file out of the library with everything known about it.
func (c *Core) RemoveFile(id string) error {
	if err := c.ledger.RemoveFile(id); err != nil {
		return err
	}
	c.mu.Lock()
	delete(c.running, "file:"+id)
	c.mu.Unlock()
	return nil
}

// SetByName records whether networks may be told a file's name.
func (c *Core) SetByName(id string, byName bool) error { return c.ledger.SetByName(id, byName) }

// AddLead records a link where the user says a copy of a file lives. The link belongs to the
// file: every network that can check such links is handed it at the next survey. A network
// that would tell the link to someone other than its own host gets it only if shared is
// set: a link can carry a secret, so who else learns it is the user's choice, link by link.
// Giving a link again changes that choice.
func (c *Core) AddLead(fileID, link string, shared bool) (LeadView, error) {
	link = c.written(strings.TrimSpace(link))
	if scheme(link) == "" || len(link) > maxSettingLength {
		return LeadView{}, fmt.Errorf("%w: that is not a link", ErrInvalid)
	}
	view := c.leadView(ledger.Lead{Link: link, Shared: shared, AddedAt: c.now()})
	if len(view.Told)+len(view.Withheld) == 0 {
		return LeadView{}, fmt.Errorf("%w: no network here can check %s: links", ErrInvalid, scheme(link))
	}
	if err := c.ledger.AddLead(fileID, view.Lead); err != nil {
		return LeadView{}, err
	}
	c.forget() // a survey kept for replay was asked without the link
	leads, err := c.ledger.Leads(fileID)
	if err != nil {
		return LeadView{}, err
	}
	for _, kept := range leads { // as the ledger keeps it: a link given before has its first date
		if kept.Link == link {
			view.Lead = kept
		}
	}
	return view, nil
}

// RemoveLead takes a link back: no network is told it again, and the copies it led to are
// forgotten. What the networks answered while it was there stays on record.
func (c *Core) RemoveLead(fileID, link string) error {
	if _, err := c.ledger.File(fileID); err != nil {
		return err
	}
	if err := c.ledger.RemoveLead(fileID, strings.TrimSpace(link)); err != nil {
		return err
	}
	c.forget() // a survey kept for replay still shows those copies
	return nil
}

// scheme returns the URI scheme of a link in lower case, or "" when the text is no link: a
// link is its scheme (RFC 3986, section 3.1), a colon and something behind it, on one line.
// Nothing more is read. What follows the colon is the business of the network that checks
// links of that scheme, and need not be an address as the web writes one: in
// at://did:plc:… the id of an account has colons where a web address has its port.
func scheme(link string) string {
	name, rest, found := strings.Cut(link, ":")
	if !found || rest == "" || !linkScheme.MatchString(name) || strings.ContainsFunc(rest, unicode.IsControl) {
		return ""
	}
	return strings.ToLower(name)
}

var linkScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*$`)

// written returns a link as it is kept. One that names no scheme and begins the way a
// network says its links are written without one (sdk.Manifest.BareLeads) is given that
// network's scheme: Hyphanet's pages show a key as "CHK@…", and a user pastes what is shown.
//
// The same holds for such a link behind a web address at this computer, which is how a
// browser shows it at the pages of the user's own program: http://127.0.0.1:8888/CHK@…
// No network can be asked about a web address at this computer, so nothing is lost; what
// is kept is the link without that address, under its own scheme if it stands there.
func (c *Core) written(link string) string {
	text := link
	if scheme(link) != "" {
		var local bool
		if text, local = atThisComputer(link); !local {
			return link
		}
	}
	for _, n := range c.all() {
		m := n.plugin.Manifest
		if text != link && takes(m, text) && len(m.BareLeads) > 0 {
			return text // the pages of the program take a link with its scheme too
		}
		for _, start := range m.BareLeads {
			if len(m.Leads) > 0 && len(text) > len(start) && strings.HasPrefix(text, start) {
				return m.Leads[0] + ":" + text
			}
		}
	}
	return link
}

// atThisComputer returns what stands behind the host in a web address at this computer
// (http://127.0.0.1:8888/<that>), as it was written, and whether the link is such an
// address: at 127.0.0.1, ::1 or localhost, on any port, without a login.
func atThisComputer(link string) (string, bool) {
	u, err := url.Parse(link)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return "", false
	}
	if host := strings.ToLower(u.Hostname()); host != "127.0.0.1" && host != "::1" && host != "localhost" {
		return "", false
	}
	_, rest, found := strings.Cut(link[strings.Index(link, "://")+3:], "/")
	return rest, found
}

// takes reports whether a network can check a link, going by its scheme.
func takes(m sdk.Manifest, link string) bool {
	return slices.Contains(m.Leads, scheme(link))
}

// mayLearn reports whether a network that can check a link may be told it: always when it
// asks only the link's own host, and otherwise only when the user allowed it for this link.
func mayLearn(m sdk.Manifest, lead ledger.Lead) bool {
	return lead.Shared || !m.SharesLeads
}

// leadView says which networks learn a link.
func (c *Core) leadView(lead ledger.Lead) LeadView {
	view := LeadView{Lead: lead, Told: []string{}, Withheld: []string{}}
	for _, n := range c.all() {
		m := n.plugin.Manifest
		switch {
		case !takes(m, lead.Link):
		case mayLearn(m, lead):
			view.Told = append(view.Told, m.ID)
		default:
			view.Withheld = append(view.Withheld, m.ID)
		}
	}
	return view
}

// Measures returns what the ledger can say about each network across the library.
func (c *Core) Measures() ([]ledger.Measure, error) {
	measures, err := c.ledger.Measures()
	if measures == nil {
		measures = []ledger.Measure{}
	}
	return measures, err
}
