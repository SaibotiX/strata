// Package ipfs is the strata network for IPFS, the InterPlanetary File System.
//
// IPFS names content by its hash (a content id, CID) and keeps a record of who offers each
// id. strata does not join the network as a peer. It asks three kinds of service over HTTPS,
// each a kind of source row with a file of its own: routers, which list the providers of a
// CID (router.go), gateways, which say whether they hold a block already (gateway.go), and
// accounts at the pinning service Pinata, which list the files they keep (pinata.go).
//
// What is asked about: the content ids the file has under the settings files are usually
// added with (namer.go computes them when strata reads the file), the one that follows from
// its SHA-256 alone, every ipfs: link the user gave for the file, and every copy a row
// showed before (cid.go). This file holds the manifest, gathers those questions and puts
// them to every row at once.
package ipfs

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the IPFS network.
var Plugin = sdk.Plugin{Manifest: manifest, Open: open, Namers: namers}

var manifest = sdk.Manifest{
	Contract: 1,
	ID:       "ipfs",
	Version:  "0.1.0",
	Name:     "IPFS",
	Born:     2015,
	Summary: "A network that names every file by a fingerprint of its content and keeps it wherever someone " +
		"chooses to keep it; strata asks who offers your file under the names the usual ways of adding a file " +
		"give it, and what an ipfs:// link you give leads to.",
	Exposure: "Every router, gateway and Pinata account that is switched on sees your internet address and the " +
		"content ids it is asked about: the fingerprints IPFS gives your file, which strata works out from its " +
		"bytes on this computer, or the id in a link you gave.",
	Locate:  []string{"sha256", "cid"},
	Leads:   []string{"ipfs"},
	Sources: []sdk.SourceKind{routerKind, gatewayKind, pinataKind},
	// Any kind will do, and without a row of any nobody can be asked.
	NeedsSource: true,
	// A row is asked at the address the user sees in it and nowhere else; an account at
	// Pinata at the one address of Pinata's API.
	Reach: []string{"setting:router.address", "setting:gateway.address", pinataHost + ":443"},
	// One survey costs a row one request for each content id: up to four for the file
	// itself (its id under each of three profiles and as one raw block, fewer where those
	// are one id) and one for each link, sixteen at most (maxQuestions); a gateway that
	// says yes by status alone costs one more, an account at Pinata one more for each id
	// that has two spellings. At most 30 surveys an hour are at most 120 requests an hour
	// to a row about files, one every 30 seconds, and 210 to an account, where Pinata
	// allows 60 a minute. Public routers state no limit and are offered as best effort.
	// Unattended: no row ships, so every row is one the user added or switched on, and a
	// router is what the network's own nodes ask unwatched for every block they look for.
	Pace: sdk.Pace{PerHour: 30, Unattended: true},
}

// maxBlock is the largest block the network moves: "the maximum block size defined by the
// bitswap spec", 2 MiB (Boxo and Kubo use the same limit). A larger file is never one
// block, so its SHA-256 names nothing here.
const maxBlock = 2 << 20

// maxQuestions bounds the content ids one survey asks every row about: the file's own,
// of which strata computes four at most, and then its links. So a file with very many
// links does not become very many requests. A copy a row showed before is asked about
// beyond it: there are no more of those than the row was once asked about.
const maxQuestions = 16

// network is IPFS, switched on. It holds no connection: every request is the host's.
type network struct {
	sdk.Unsupported // no search: the network knows ids, not words; no hand-off: the locator is the link
	host            sdk.Host
}

func open(h sdk.Host) (sdk.Network, error) {
	return &network{host: h}, nil
}

// errNoRow is what Locate and Check return while nothing can be asked. The core does not
// call a network that needs a source and has none switched on (NeedsSource), so this is
// seen only where rows changed under a call; it names the way out all the same.
var errNoRow = fmt.Errorf("%w: no router, no gateway and no Pinata account is switched on; switch one on, or add your own, under Networks", sdk.ErrNotReady)

// question is one content a row is asked about.
type question struct {
	content
	// via is the user's link that leads to this content, exactly as it came in.
	via string
	// known is the copy the row being asked reported before under this locator.
	known *sdk.Sighting
	// single says the id is a name of the file itself under a profile that puts a file of
	// its size into one block. It changes no answer: it spares a file of one block the
	// trace line about what a first block leaves open.
	single bool
}

// oneBlock reports whether the block the id names is the whole content: a raw block,
// which links to nothing, or the one block of the file itself. Any other block may be the
// first of several, the root of a tree.
func (q question) oneBlock() bool { return q.id.codec == codecRaw || q.single }

// sighting is the copy a row reports for a question. A row answers for the id it was asked
// about, so the copy has the names that id asserts, unless a path leads on from the id to
// something inside. The id is stated as it is, never with a profile: whether it is the
// file's the core decides.
//
// For content of several blocks the id is that of the first block, which lists the others,
// and that block is all a row answers for: a router lists the peers that announce it, a
// gateway says that it has it at hand. Neither says that the rest is there, and nothing on
// this network can be asked that without fetching the rest. Both are how IPFS itself says
// who has what an id names, and both are stated alike.
func (q question) sighting(source string) sdk.Sighting {
	s := sdk.Sighting{Source: source, Locator: q.locator(), Via: q.via}
	if q.path == "" {
		s.Names, s.Proof = q.id.names(), sdk.Addressed
	}
	return s
}

// asking is how the rows of one kind are asked.
type asking struct {
	ask   func(*network, context.Context, sdk.Sink, sdk.Source, []question) error
	check func(*network, context.Context, sdk.Sink, sdk.Source) error
}

// kinds holds, for each kind of row, how it is asked.
var kinds = map[string]asking{
	routerKind.Kind:  {(*network).askRouter, (*network).checkRouter},
	gatewayKind.Kind: {(*network).askGateway, (*network).checkGateway},
	pinataKind.Kind:  {(*network).askPinata, (*network).checkPinata},
}

// rows returns the rows that are switched on, as they are right now.
func (n *network) rows() (rows []sdk.Source) {
	for _, row := range n.host.Settings().Sources {
		if _, known := kinds[row.Kind]; known {
			rows = append(rows, row)
		}
	}
	return rows
}

// byID groups questions by their content id, in the order the ids first come. A row that
// is asked by the id alone answers every path below it with one question.
func byID(questions []question) (groups [][]question) {
	at := map[string]int{}
	for _, q := range questions {
		root := q.id.String()
		i, grouped := at[root]
		if !grouped {
			i = len(groups)
			at[root], groups = i, append(groups, nil)
		}
		groups[i] = append(groups[i], q)
	}
	return groups
}

// Locate asks every row about the file's own content ids, the user's links and the copies
// that row showed before.
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rows := n.rows()
	if len(rows) == 0 {
		return errNoRow
	}
	general, why := n.questions(f, out)
	on := map[string]bool{}
	for _, row := range rows {
		on[row.ID] = true
	}
	owned := map[string][]question{} // row id -> the copies it showed before
	seen := map[[2]string]bool{}
	left := 0
	for i, k := range f.Known {
		if k.Source == "" {
			continue // a link: among the general questions
		}
		if !on[k.Source] {
			left++
			continue
		}
		c, err := parseLink(k.Locator)
		if err != nil || c.locator() != k.Locator {
			// Not a locator this plugin makes: nothing a row could be asked about.
			sdk.Tracef(out, "A known copy at %s is not re-checked: its address is not one strata wrote.", shown(k.Locator))
			continue
		}
		if id := [2]string{k.Source, c.locator()}; !seen[id] {
			seen[id] = true
			owned[k.Source] = append(owned[k.Source], question{content: c, known: &f.Known[i]})
		}
	}
	if left > 0 {
		sdk.Tracef(out, "%d known %s not re-checked: the row that reported %s is switched off.",
			left, plural(left, "copy is", "copies are"), plural(left, "it", "them"))
	}
	if len(general) == 0 && len(owned) == 0 {
		return why
	}
	var asking sync.WaitGroup
	for _, row := range rows {
		asking.Go(func() {
			defer contain(out, row.ID)
			if err := kinds[row.Kind].ask(n, ctx, out, row, merge(general, owned[row.ID])); err != nil {
				out.Failed(row.ID, err)
			}
		})
	}
	asking.Wait()
	return ctx.Err()
}

// questions gathers what every row is asked about: the content ids of the file, and the
// user's links. When there is nothing to ask by, why says so to a person.
func (n *network) questions(f sdk.File, out sdk.Sink) (general []question, why error) {
	at := map[string]int{} // locator -> its place in general
	left := 0              // content ids that found no room
	add := func(q question) int {
		i, asked := at[q.locator()]
		switch {
		case asked:
			if general[i].via == "" {
				general[i].via = q.via
			}
			general[i].single = general[i].single || q.single
		case len(general) == maxQuestions:
			left++
			return -1
		default:
			i = len(general)
			at[q.locator()] = i
			general = append(general, q)
		}
		return i
	}
	// The file's own ids: what its bytes are called under each profile, and as one block.
	var how [maxQuestions][]string   // for each of them, what of the file it is
	var written [maxQuestions]string // and how the file's passport writes it
	own := func(id cid, single bool, what, text string) {
		if i := add(question{content: content{id: id}, single: single}); i >= 0 {
			how[i] = append(how[i], what)
			if written[i] == "" {
				written[i] = text
			}
		}
	}
	computed := false // whether the file came with a content id strata worked out
	for _, name := range f.Names {
		if name.Scheme != "cid" {
			continue
		}
		id, err := namedCID(name)
		if err != nil {
			sdk.Tracef(out, "One of this file's names is not asked about: %v.", err)
			continue
		}
		computed = true
		what, text := inPassport(name)
		own(id, oneBlock(name.Profile, f.Size), what, text)
	}
	switch id, named := rawCID(f.Name("sha256")); {
	case named && f.Size <= maxBlock:
		own(id, true, "id as one raw block, which follows from its SHA-256", "")
	case computed:
	case !named:
		why = fmt.Errorf("%w: IPFS is asked by a content id of a file, which strata works out from its bytes or its SHA-256, "+
			"or by an ipfs:// link, and this file has none of these in a form strata can use", sdk.ErrUnsupported)
	default:
		sdk.Tracef(out, "This file has %d bytes. IPFS cuts a file of more than 2 MiB into blocks and names it by how it was cut, "+
			"which its SHA-256 does not tell. The file came without such names: only its ipfs:// links can be asked about.", f.Size)
		// True linked and as a plugin file: the plugin is not told which way it runs.
		why = fmt.Errorf("%w: this file has %d bytes, and strata has not worked out the content ids a file of more than 2 MiB "+
			"has on IPFS; give its ipfs:// link to follow it there, or add the file to strata again, which helps unless IPFS "+
			"itself was added to this strata as a plugin file: such a plugin cannot work those ids out", sdk.ErrUnsupported, f.Size)
	}
	for i, what := range how[:len(general)] {
		// A row is asked in base32. Where the passport writes the id otherwise (Qm…), that
		// is the spelling a person looks for, and both are shown.
		id := general[i].id.String()
		if written[i] != "" && written[i] != id {
			id = written[i] + " (" + id + " in the requests)"
		}
		sdk.Tracef(out, "Asking about %s: this file's %s.", id, enumerate(what))
	}
	for _, k := range f.Known {
		if k.Source != "" {
			continue
		}
		c, err := parseLink(k.Locator)
		if err != nil {
			sdk.Tracef(out, "The link %s is not asked about: %v.", shown(k.Locator), err)
			continue
		}
		add(question{content: c, via: k.Locator})
	}
	if left > 0 {
		sdk.Tracef(out, "%d further %s of this file and its links %s not asked about: one survey asks about %d at most.",
			left, plural(left, "content id", "content ids"), plural(left, "is", "are"), maxQuestions)
	}
	return general, why
}

// inPassport returns what a content id of the file is called on the file's page, in
// quotes, and how it is written there: the label and the text of the namer that made it.
// A name of a profile this plugin does not bring has neither.
func inPassport(name sdk.Name) (what, text string) {
	for _, namer := range namers {
		if namer.Profile == name.Profile {
			return `"` + namer.Label + `"`, namer.Text(name)
		}
	}
	return "content id from elsewhere", ""
}

// merge returns the questions for one row: the general ones, each with the copy this row
// showed before under the same locator, and then the row's other known copies.
func merge(general, owned []question) []question {
	questions := append([]question(nil), general...)
	at := map[string]int{}
	for i, q := range questions {
		at[q.locator()] = i
	}
	for _, q := range owned {
		if i, asked := at[q.locator()]; asked {
			questions[i].known = q.known
		} else {
			questions = append(questions, q)
		}
	}
	return questions
}

// Check asks every row for a sign of life, all at once.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rows := n.rows()
	if len(rows) == 0 {
		return errNoRow
	}
	var asking sync.WaitGroup
	for _, row := range rows {
		asking.Go(func() {
			defer contain(out, row.ID)
			if err := kinds[row.Kind].check(n, ctx, out, row); err != nil {
				out.Failed(row.ID, err)
			}
		})
	}
	asking.Wait()
	return ctx.Err()
}

// contain turns a fault while one row is asked into that row's failure. The core guards
// the goroutine it calls a plugin on, but not the ones a plugin starts, where a panic
// would take strata down with it.
func contain(out sdk.Sink, source string) {
	if fault := recover(); fault != nil {
		out.Failed(source, fmt.Errorf("the IPFS plugin broke while asking (%v): a fault in the plugin, not in what was asked", fault))
	}
}

// name is what people call a row.
func name(row sdk.Source) string {
	if row.Name != "" {
		return row.Name
	}
	return row.ID
}

// enumerate writes a list as people do: "a", "a and b", "a, b and c".
func enumerate(parts []string) string {
	if len(parts) < 2 {
		return strings.Join(parts, "")
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
