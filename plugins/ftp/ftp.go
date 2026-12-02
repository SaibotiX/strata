// Package ftp is the strata network for FTP servers.
//
// An FTP server holds files under paths. It has no search and cannot be asked by a hash, so
// strata does two things there: it checks again the ftp: links the user gave for a file and
// the copies it already knows, and it asks for the file's name in the folders the user
// named as rows. Everything is asked on the control connection: no listing, no transfer and
// no data connection is ever opened.
//
// This file holds the manifest and the fan-out of the two questions; address.go reads rows
// and links and builds locators; reply.go reads what a server sends; session.go holds one
// conversation from the greeting to QUIT; path.go asks about one path and says which
// answers prove that nothing is there.
package ftp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the FTP network.
var Plugin = sdk.Plugin{Manifest: manifest(), Open: open}

const (
	// folderKind is the one kind of source row: a folder on an FTP server.
	folderKind = "folder"
	// The fields of a folder row.
	addressField  = "url"
	userField     = "user"
	passwordField = "password"
	ownField      = "own_certificate"
	plainField    = "plain"
)

// born is the start of the year FTP appeared: RFC 114, "A File Transfer Protocol", is dated
// 16 April 1971. No copy on an FTP server is older.
var born = time.Date(1971, 1, 1, 0, 0, 0, 0, time.UTC)

func manifest() sdk.Manifest {
	return sdk.Manifest{
		Contract: 1,
		ID:       "ftp",
		Version:  "0.1.0",
		Name:     "FTP",
		Born:     born.Year(),
		Summary: "File servers from the internet's first years, which hold files under paths: strata checks " +
			"the ftp: links you give for a file and looks for the file's name in folders you name, " +
			"without fetching anything.",
		Exposure: "Each FTP server named in a folder or in a link sees your internet address, the login it is " +
			"given and the paths asked for, which in a folder is the file's name; unless the server offers " +
			"encryption, anyone on the way reads the same, login and paths included.",
		Locate: []string{sdk.Label},
		Leads:  []string{"ftp"},
		Sources: []sdk.SourceKind{{
			Kind: folderKind,
			Name: "FTP folder",
			Summary: "A folder on an FTP server: strata asks whether a file of the same name is in it. A folder " +
				"that is on is also asked in the background, when strata checks your files again.",
			Fields: []sdk.Field{
				{Key: addressField, Label: "Folder", Kind: sdk.Text, Required: true,
					Help: "The folder's address, like ftp://ftp.example.org/pub/files/."},
				{Key: userField, Label: "User name", Kind: sdk.Text,
					Help: "Leave empty to log in as a guest, which public servers allow."},
				{Key: passwordField, Label: "Password", Kind: sdk.Secret,
					Help: "It is sent only once the connection is encrypted."},
				{Key: ownField, Label: "Server makes its own certificate", Kind: sdk.Toggle, Default: "false",
					Help: "Switch on if no authority vouches for this server's certificate: the first one it shows is " +
						"then taken as the server's and kept, and your password is sent under it."},
				{Key: plainField, Label: "Allow login without encryption", Kind: sdk.Toggle, Default: "false",
					Help: "Leave off unless this server offers no encryption: with it on, your password can be read on the way."},
			},
		}},
		// A row's host on any port, because the user typed it; for a link any public host,
		// but on FTP's own port alone: a link is text from anywhere, and port 21 is where the
		// protocol lives. A link to another port is asked only at the host of a row.
		Reach: []string{"setting:" + folderKind + "." + addressField, "public:21"},
		// One survey costs each server one login and a few status lines, never a transfer.
		// FTP servers count logins (they greet with "user 14 of 1000"), so FTP has a ceiling
		// of its own, as Usenet, the other network that logs in, does. Unattended: every server asked is
		// one the user named, in a row or a link, and a re-check is what tells the ledger
		// that a copy is gone.
		Pace: sdk.Pace{PerHour: 20, Unattended: true},
	}
}

// network is FTP, switched on. It holds nothing between calls: every conversation is
// opened, held and ended inside one of them, and the one thing that lasts, a server's wish
// to be left alone, is kept through the host (quiet.go).
type network struct {
	sdk.Unsupported // no search (FTP has none), no hand-off (a locator is the address a client opens)
	host            sdk.Host
}

func open(h sdk.Host) (sdk.Network, error) { return &network{host: h}, nil }

// sideBySide is how many servers are asked at the same time.
const sideBySide = 8

// question is one path asked of one server.
type question struct {
	source  string // the id of the row it belongs to; "" for a link
	locator string // what the answer is reported under
	path    string // the path as it is sent
	known   bool   // the copy is in File.Known: only such a copy can be gone
	named   bool   // the row's folder with the file's name: its "no" is the row's "nothing"
}

// Locate asks every switched-on folder for a file of f's name, and asks again about every
// copy and link in f.Known.
//
// A link is asked as it says: at its host, with its login or as a guest, and answered under
// its own text. A copy a row reported is asked with that row's login, if the copy still
// lies in the row's folder: copies of a row that is switched off, gone or moved are left
// alone.
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	folders, refused := n.folders(out)
	plan := &plan{by: map[target][]question{}}
	byName := f.Label != "" && isSegment(f.Label)
	switch {
	case len(folders) == 0:
	case f.Label == "":
		out.Trace("The file's name is kept private, so no folder is asked for it.")
	case !byName:
		out.Trace("The file's name cannot be asked for as one name in a folder (it holds a slash, a line break, " +
			"or is too long): no folder is asked for it.")
	}
	if byName {
		for _, d := range folders {
			plan.add(d.t, question{source: d.row.ID, locator: d.locator(f.Label), path: join(d.path, f.Label), named: true})
		}
	}
	refused = n.known(plan, folders, f.Known, out) || refused
	if len(plan.order) == 0 && !refused {
		if len(folders) == 0 {
			return fmt.Errorf("%w: no FTP folder is switched on, and the file has no ftp: link to check", sdk.ErrNotReady)
		}
		return fmt.Errorf("%w: an FTP folder is asked by a file's name, and strata was given none it can ask by", sdk.ErrUnsupported)
	}
	n.each(plan, out, func(t target, asked []question) { n.locate(ctx, out, t, asked, f.Size) })
	return ctx.Err()
}

// known adds the copies and links of File.Known to the plan. It reports whether a link was
// refused: then the network was asked something, and answered it.
func (n *network) known(plan *plan, folders []folder, known []sdk.Sighting, out sdk.Sink) (refused bool) {
	rows := map[string]folder{}
	hosts := map[string]bool{}
	for _, d := range folders {
		rows[d.row.ID] = d
		hosts[d.t.host] = true
	}
	seen := map[[2]string]bool{}
	left := 0
	for _, k := range known {
		id := [2]string{k.Source, k.Locator}
		if seen[id] {
			continue
		}
		seen[id] = true
		if k.Source != "" {
			d, on := rows[k.Source]
			path, here := d.pathOf(k.Locator)
			if !on || !here {
				left++
				continue
			}
			plan.add(d.t, question{source: k.Source, locator: k.Locator, path: path, known: true})
			continue
		}
		t, path, err := readLink(k.Locator)
		if err == nil && t.port != defaultPort && !hosts[t.host] {
			err = fmt.Errorf("a link to %s names port %d: strata asks a server on another port than FTP's own, 21, "+
				"only if one of your folders is on that server", t.host, t.port)
		}
		if err != nil {
			out.Failed("", err)
			refused = true
			continue
		}
		plan.add(t, question{locator: k.Locator, path: path, known: true})
	}
	if left > 0 {
		sdk.Tracef(out, "%d known %s not re-checked: the folder that reported %s is switched off, gone, or has a new address.",
			left, plural(left, "copy is", "copies are"), plural(left, "it", "them"))
	}
	return refused
}

// locate holds one conversation and reports what the server said about each path.
func (n *network) locate(ctx context.Context, out sdk.Sink, t target, asked []question, size int64) {
	s, err := n.connect(ctx, out, t)
	if err != nil {
		failAll(out, asked, err)
		return
	}
	defer s.quit()
	// For each row: whether its question by name got a proven no, and whether anything
	// else than a proven no came back from it.
	type tally struct{ no, other bool }
	rows := map[string]*tally{}
	var hashing []question // found with the size of the file: the server is asked for a hash, last
	var copies []sdk.Sighting
	for i, q := range asked {
		row := rows[q.source]
		if row == nil && q.source != "" {
			row = &tally{}
			rows[q.source] = row
		}
		e, err := s.look(q.path)
		if err != nil {
			failAll(out, asked[i:], err)
			for _, rest := range asked[i:] {
				if rows[rest.source] != nil {
					rows[rest.source].other = true
				}
			}
			break
		}
		if row != nil {
			row.no = row.no || (q.named && e.state == absent)
			row.other = row.other || e.state != absent
		}
		switch e.state {
		case there:
			found := sdk.Sighting{Source: q.source, Locator: q.locator, Title: clean(base(q.path), 200),
				Size: e.size, Born: e.born, Holder: t.name(), Copies: 1}
			if size > 0 && e.size == size && s.hashes() {
				hashing, copies = append(hashing, q), append(copies, found)
				continue
			}
			out.Found(found)
		case absent:
			if q.known {
				out.Gone(q.source, q.locator)
			}
		case aFolder:
			out.Failed(q.source, fmt.Errorf("%s is a folder at %s, not a file: strata asks about files", t.show(q.path), t.name()))
		default:
			out.Failed(q.source, e.why)
		}
	}
	// A hash makes the server read the whole file, so it is asked for only where the size
	// already agrees, and after everything else: a server that takes too long over it has
	// then cost nothing but the names.
	for i, q := range hashing {
		if names := s.hash(q.path, size); len(names) > 0 {
			copies[i].Names, copies[i].Proof = names, sdk.Asserted
		}
		out.Found(copies[i])
	}
	for id, row := range rows {
		if row.no && !row.other {
			out.Nothing(id)
		}
	}
}

// Check logs in at the server of every switched-on folder and sees that the folder is
// there. Links are not checked here: each is asked when its file is.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	folders, refused := n.folders(out)
	if len(folders) == 0 && !refused {
		out.Trace("No FTP folder is switched on, so there is nothing to test. Links you give for a file are " +
			"checked as they are given, at their own servers.")
		return nil
	}
	plan := &plan{by: map[target][]question{}}
	for _, d := range folders {
		plan.add(d.t, question{source: d.row.ID, path: d.path})
	}
	n.each(plan, out, func(t target, asked []question) {
		s, err := n.connect(ctx, out, t)
		if err != nil {
			failAll(out, asked, err)
			return
		}
		defer s.quit()
		for i, q := range asked {
			if err := s.folder(q.path); err != nil {
				out.Failed(q.source, forRow(err))
				if s.lost {
					failAll(out, asked[i+1:], err)
					return
				}
			}
		}
	})
	return ctx.Err()
}

// folders returns the rows whose address can be asked, and reports the others as failed.
func (n *network) folders(out sdk.Sink) (usable []folder, refused bool) {
	for _, row := range n.host.Settings().Of(folderKind) {
		d, err := readFolder(row)
		if err != nil {
			out.Failed(row.ID, fmt.Errorf("%w: %v", sdk.ErrNotReady, err))
			refused = true
			continue
		}
		usable = append(usable, d)
	}
	return usable, refused
}

// plan is what each server is asked in one call: one conversation for each server and
// login, carrying every path asked of it, in the order the questions came up.
type plan struct {
	order []target
	by    map[target][]question
}

func (p *plan) add(t target, q question) {
	asked, planned := p.by[t]
	if !planned {
		p.order = append(p.order, t)
	}
	for i, same := range asked {
		if same.source == q.source && same.locator == q.locator {
			asked[i].known = same.known || q.known
			asked[i].named = same.named || q.named
			return
		}
	}
	p.by[t] = append(asked, q)
}

// each runs do for every conversation of the plan and waits for all. Servers are asked
// side by side, a few at a time; the logins at one server one after another, because a
// server counts the connections of an address and some call several at once abuse.
func (n *network) each(p *plan, out sdk.Sink, do func(target, []question)) {
	var servers []string
	logins := map[string][]target{}
	for _, t := range p.order {
		if _, listed := logins[t.addr()]; !listed {
			servers = append(servers, t.addr())
		}
		logins[t.addr()] = append(logins[t.addr()], t)
	}
	var asking sync.WaitGroup
	side := make(chan struct{}, sideBySide)
	for _, server := range servers {
		asking.Go(func() {
			side <- struct{}{}
			defer func() { <-side }()
			for _, t := range logins[server] {
				func() {
					defer contain(out, p.by[t])
					do(t, p.by[t])
				}()
			}
		})
	}
	asking.Wait()
}

// contain turns a fault while one server is asked into the failure of what was asked of
// it. The core guards the goroutine it calls a plugin on, but not the ones a plugin
// starts, where a panic would take strata down with it.
func contain(out sdk.Sink, asked []question) {
	if fault := recover(); fault != nil {
		failAll(out, asked, fmt.Errorf("the ftp plugin broke while asking (%v): a fault in the plugin, not in what was asked", fault))
	}
}

// failAll reports that the questions could not be put: once for each row, and once for
// the links among them.
func failAll(out sdk.Sink, asked []question, err error) {
	told := map[string]bool{}
	for _, q := range asked {
		if told[q.source] {
			continue
		}
		told[q.source] = true
		if q.source != "" {
			out.Failed(q.source, forRow(err))
			continue
		}
		out.Failed("", err)
	}
}

// forRow says to the owner of a row what a link's owner cannot do about a server without
// encryption, allow the login in plain text, and about one that makes its own certificate:
// say that it does.
func forRow(err error) error {
	if errors.Is(err, errOwnCertificate) {
		return fmt.Errorf("%w: %v; if this is your server and it makes its own certificate, switch on "+
			"\"Server makes its own certificate\" for this folder", sdk.ErrNotReady, err)
	}
	if errors.Is(err, errNoEncryption) {
		return fmt.Errorf("%w: %v; if you accept that your password can be read on the way, switch on "+
			"\"Allow login without encryption\" for this folder", sdk.ErrNotReady, err)
	}
	return err
}

// base is the last name of a path.
func base(path string) string { return path[strings.LastIndex(path, "/")+1:] }

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
