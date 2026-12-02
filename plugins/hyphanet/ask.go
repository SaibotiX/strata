package hyphanet

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// The question. Hyphanet has no "who has this": the node is told to fetch a key and to
// return nothing (ClientGet with ReturnType=none), and tells how the fetch went. One
// connection carries every key of a call. Three things hold for every answer:
//
//   - A copy is one the node fetched whole (DataFound). The node has then held the bytes
//     against the hashes of the insert, so those hashes are the copy's names.
//   - "Not found" is no proof. The node gives up after one search, which fails for keys that
//     are there, and nobody on Hyphanet can say "no": nothing is reported, and a copy seen
//     before stays as it was last seen.
//   - The node answers from its own stores where it can, and says of no block where it came
//     from. A find shortly after another one, or after an insert at this node, may say no
//     more than that the node still has the blocks.

const (
	// fetchPatience is how long the node is given for all keys of one call. Then strata
	// hangs up, which ends the requests at the node. A node gives up a key that is nowhere
	// by itself; blocks at hand come fast, the rest at the speed of the network.
	fetchPatience = 20 * time.Minute
	// maxQuestions bounds the keys of one call: each is a retrieval by the user's node.
	maxQuestions = 16
	// verbosity asks for the messages on the way: progress in blocks (1), the hashes of
	// the insert (8), the type (32) and the length (64). The message "SendingToNetwork"
	// (2) is left out: the node sends it for fetches it answers from its own store.
	verbosity = 1 + 8 + 32 + 64
	// maxBlocks bounds a count of blocks that is believed: far more than the largest file
	// has, and small enough to reckon with.
	maxBlocks = 1 << 40
)

// hashFields are the hashes the node states for an insert (ExpectedHashes), with the
// scheme each is in strata and its length in bytes.
var hashFields = []struct {
	field, scheme string
	bytes         int
}{
	{"Hashes.SHA256", "sha256", 32}, {"Hashes.SHA1", "sha1", 20}, {"Hashes.MD5", "md5", 16},
	{"Hashes.SHA512", "sha512", 64}, {"Hashes.TTH", "tth", 24}, {"Hashes.ED2K", "ed2k", 16},
}

// question is one key that is asked about, and what the node said of it so far.
type question struct {
	key      key
	id       string   // the request's Identifier: counted, 1, 2, 3
	kind     string   // what it is: "a link", "the file's key", "the file's key under its name"
	what     string   // how a sentence names it: "the link …" or "the file's key …"
	locators []string // the copies it is reported as: the link as given, or freenet: and the key

	done      bool
	shortened bool       // the key was asked again without what stood behind it (see shorter)
	stated    int64      // the length the node stated last; 0 while it states none
	hashes    []sdk.Name // the hashes the node states
	finalized bool       // the node fetches the file itself now, and knows how many blocks it needs
	needed    int64
	got       int64
	atFinal   int64 // the blocks it had when it said so
	quarter   int64 // the next quarter of the blocks that gets a trace line
}

// Locate asks the node to fetch every key the file comes with: the links the user gave,
// the copies shown before, and the file's own keys.
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("asking Hyphanet was cut short: %w", context.Cause(ctx))
	}
	questions, refused := gather(f, out)
	if len(questions) == 0 {
		if refused {
			return nil // every link was refused with words of its own
		}
		return fmt.Errorf("%w: Hyphanet is asked about a link you give a file (freenet:, hyphanet:, hypha:) or by the key "+
			"your node works out for the file, and strata was given neither", sdk.ErrUnsupported)
	}
	s, err := connect(ctx, n.host, out.Trace)
	if err != nil {
		return err
	}
	defer s.close()
	port, err := s.pagesPort()
	if err != nil {
		return fmt.Errorf("%w: your Hyphanet node broke off after the hello (%v)", sdk.ErrUnreachable, err)
	}
	return s.ask(ctx, questions, f.Size, port, out)
}

// gather makes the questions of one call, each key once. A link that is no key fails with
// words that name it; refused says that this happened.
func gather(f sdk.File, out sdk.Sink) (questions []*question, refused bool) {
	add := func(k key, kind, what, locator string) {
		for _, q := range questions {
			if q.key.ask == k.ask {
				if !slices.Contains(q.locators, locator) {
					q.locators = append(q.locators, locator)
				}
				return
			}
		}
		if len(questions) == maxQuestions {
			sdk.Tracef(out, "Not asked this time, %d keys are the most for one question: %s", maxQuestions, what)
			return
		}
		questions = append(questions, &question{key: k, kind: kind, what: what, locators: []string{locator}, id: strconv.Itoa(len(questions) + 1)})
	}
	// The file's own keys first: a copy shown before under one of them is handed back with
	// the links, and is that key's question, not a link of the user's.
	for _, name := range f.Names {
		if name.Scheme != schemeCHK {
			continue
		}
		k, err := ownKey(name, f.Label)
		if err != nil {
			sdk.Tracef(out, "A name of the file under the scheme chk is not asked about: %v", err)
			continue
		}
		kind := "the file's key"
		if name.Profile == profileNamed {
			kind = "the file's key under its name"
		}
		add(k, kind, kind+" "+shown(k.ask), locatorPrefix+k.ask)
	}
	for _, known := range f.Known {
		k, err := readLink(known.Locator)
		if err != nil {
			refused = true
			out.Failed("", fmt.Errorf("the link %s is no key of Hyphanet: %v", shown(known.Locator), err))
			continue
		}
		add(k, "a link", "the link "+shown(known.Locator), known.Locator)
	}
	return questions, refused
}

// pagesPort asks the node on which port its own pages are, where a copy can be opened.
// It returns 0 where the node does not tell, or has no pages at 127.0.0.1.
func (s *session) pagesPort() (int, error) {
	s.conn.SetDeadline(s.host.Now().Add(helloPatience))
	s.trace("> GetConfig: on which port are the node's own pages?")
	if err := s.send("GetConfig", "WithCurrent=true"); err != nil {
		return 0, err
	}
	for {
		m, err := s.read()
		if err != nil {
			return 0, err
		}
		switch m.name {
		case "ConfigData":
			port, _ := strconv.Atoi(m.fields["current.fproxy.port"])
			here := slices.Contains(strings.Split(m.fields["current.fproxy.bindTo"], ","), "127.0.0.1")
			if m.fields["current.fproxy.enabled"] != "true" || !here || port < 1 || port > 65535 {
				s.trace("< ConfigData: the node has no pages at 127.0.0.1, so a copy gets no address to open")
				return 0, nil
			}
			s.trace(fmt.Sprintf("< ConfigData: its pages are at port %d", port))
			return port, nil
		case "ProtocolError":
			s.trace("< ProtocolError: the node does not tell its settings" + m.said() + ", so a copy gets no address to open")
			return 0, nil
		}
	}
}

// ask sends every question and reads what the node says until each one ended, the node
// stopped, or the time is over.
func (s *session) ask(ctx context.Context, questions []*question, size int64, port int, out sdk.Sink) error {
	began := s.host.Now()
	byID := map[string]*question{}
	get := func(q *question) error {
		byID[q.id] = q
		return s.send("ClientGet", "URI="+q.key.ask, "Identifier="+q.id, "Verbosity="+strconv.Itoa(verbosity),
			"ReturnType=none", "MaxRetries=0", "PriorityClass=2", "Persistence=connection", "Global=false", "WriteToClientCache=false")
	}
	for _, q := range questions {
		sdk.Tracef(out, "> ClientGet %s, %s: %s (the node fetches it and returns nothing)", q.id, q.kind, shown(q.key.ask))
		if err := get(q); err != nil {
			return fmt.Errorf("%w: your Hyphanet node took no question (%v)", sdk.ErrUnreachable, err)
		}
	}
	asked := len(questions) // identifiers are counted on: a key asked again gets the next
	s.conn.SetDeadline(began.Add(fetchPatience))
	sdk.Tracef(out, "Waiting for the node, %d minutes at most: it searches the network for each key and fetches what it finds", int(fetchPatience.Minutes()))
	open := len(questions)
	end := func(q *question) {
		q.done = true
		open--
	}
	found := func(q *question) {
		var names []sdk.Name
		var proof sdk.Proof
		names = append(names, q.hashes...)
		if q.key.chk != nil {
			names = append(names, chkName(q.key.chk))
		}
		if len(names) > 0 {
			proof = sdk.Addressed
		}
		address := ""
		if port > 0 {
			address = pageAddress(port, q.key)
		}
		for _, locator := range q.locators {
			out.Found(sdk.Sighting{Locator: locator, Address: address, Size: q.size(), Names: names, Proof: proof})
		}
	}
	var broke error
	for open > 0 && broke == nil {
		m, err := s.read()
		if err != nil {
			broke = err
			break
		}
		q := byID[m.fields["Identifier"]]
		if q != nil && q.done {
			continue // the node goes on about a request that has ended
		}
		after := s.host.Now().Sub(began).Round(time.Second)
		switch {
		case m.name == "CloseConnectionDuplicateClientName":
			broke = errors.New("another program connected to the node under the name strata drew, and the node ended this conversation")
		case m.name == "ProtocolError" && q == nil:
			if m.fields["Fatal"] == "true" {
				broke = fmt.Errorf("the node reports a fault in the conversation%s", m.said())
			}
		case q == nil:
			// A message about nothing that was asked: the node tells clients many things.
		case m.name == "ProtocolError" || m.name == "IdentifierCollision":
			sdk.Tracef(out, "< %s: %s%s", q.id, m.name, m.said())
			out.Failed("", fmt.Errorf("the node does not take %s as a key%s", q.what, m.said()))
			end(q)
		case m.name == "ExpectedHashes":
			q.hashes = hashes(m)
		case m.name == "ExpectedDataLength":
			// The last length counts, and 0 takes an earlier one back: it is what the node
			// says where the insert states none.
			if n, err := strconv.ParseInt(m.fields["DataLength"], 10, 64); err == nil && n >= 0 {
				q.stated = n
			}
		case m.name == "SimpleProgress":
			q.progress(m, out)
		case m.name == "DataFound":
			sdk.Tracef(out, "< %s: DataFound after %s: the node fetched it whole%s", q.id, after, q.told())
			found(q)
			end(q)
		case m.name == "GetFailed":
			k, ok := q.shorter(m)
			if !ok {
				s.failed(q, m, after, out)
				end(q)
				break
			}
			// The same question under the key the node names: what was said of the
			// longer one, a length or a hash, is not this one's.
			sdk.Tracef(out, "< %s: GetFailed %d after %s%s", q.id, m.code(), after, m.said())
			delete(byID, q.id)
			asked++
			*q = question{key: k, id: strconv.Itoa(asked), kind: q.kind, what: q.what, locators: q.locators, shortened: true}
			sdk.Tracef(out, "> ClientGet %s, %s without the name behind the key, as the node's own pages go on: %s", q.id, q.kind, shown(k.ask))
			if err := get(q); err != nil {
				broke = err
			}
		}
		// A fetch that would move other bytes is ended, and the user's node spared the
		// rest of the retrieval. The node tells a length apart from its progress, and a
		// little later: so the lengths are held against each other at the first block that
		// comes after the node began on the file itself.
		if q != nil && !q.done && m.name == "SimpleProgress" && q.got > q.atFinal && size > 0 && q.size() > 0 && q.size() != size {
			sdk.Tracef(out, "< %s: it holds %d bytes and the file has %d: other bytes", q.id, q.size(), size)
			sdk.Tracef(out, "> RemoveRequest %s: the node need not fetch the rest", q.id)
			if err := s.send("RemoveRequest", "Identifier="+q.id, "Global=false"); err != nil {
				broke = err
			}
			q.hashes = nil // stated by the insert, and held against no byte: not the copy's names yet
			found(q)
			end(q)
		}
	}
	if broke == nil {
		return nil
	}
	return s.brokeOff(ctx, questions, open, broke, out)
}

// brokeOff says what an early end means for the questions that were still open. What the
// node said about the others stands.
func (s *session) brokeOff(ctx context.Context, questions []*question, open int, broke error, out sdk.Sink) error {
	var unfinished []string
	for _, q := range questions {
		if !q.done {
			unfinished = append(unfinished, q.what+q.blocks())
		}
	}
	switch {
	case ctx.Err() != nil:
		return fmt.Errorf("asking Hyphanet was cut short: %w", context.Cause(ctx))
	case isTimeout(broke):
		// The plugin ends its waiting before the core does, and says for what.
		for _, what := range unfinished {
			sdk.Tracef(out, "Not finished after %d minutes, and strata hung up: %s. That proves nothing about it", int(fetchPatience.Minutes()), what)
		}
		if open < len(questions) {
			return nil
		}
		return fmt.Errorf("your Hyphanet node did not finish in %d minutes, and strata hung up: %s. That proves nothing: "+
			"a large file, or one of which few blocks are left, takes the network longer than strata waits (%w)",
			int(fetchPatience.Minutes()), strings.Join(unfinished, "; "), broke)
	}
	err := fmt.Errorf("%w: your Hyphanet node stopped talking before it had answered (%v)", sdk.ErrUnreachable, broke)
	if open == len(questions) {
		return err
	}
	for _, what := range unfinished {
		out.Failed("", fmt.Errorf("%w: nothing is known about %s", err, what))
	}
	return nil
}

// failed says what a GetFailed means. Only what the node cannot read fails a link; a
// search without a find is traced, proves nothing, and is reported as that (sdk.Unsure).
func (s *session) failed(q *question, m message, after time.Duration, out sdk.Sink) {
	code := m.code()
	sdk.Tracef(out, "< %s: GetFailed %d after %s%s", q.id, code, after, m.said())
	switch code {
	case 13, 28, 30: // data not found; not all of it found; a node says it failed a moment ago
		sdk.Tracef(out, "The node's search for %s ended without the file. That is no proof that it is nowhere: "+
			"nobody on Hyphanet can say no, and one search fails for keys that are there", q.what)
		// The network was asked, though: a link that fails beside this search is then
		// named, and is not the network's whole answer.
		sdk.Unsure(out, "")
	case 14:
		out.Failed("", fmt.Errorf("%w: your Hyphanet node found no way into the network for %s (route not found). "+
			"Is it connected to other nodes?", sdk.ErrUnreachable, q.what))
	case 27:
		out.Failed("", fmt.Errorf("%s asks for the newest edition of a site and names no single one; the node knows %s. "+
			"Give the link with the edition the file lies at", q.what, shown(orUnknown(m.fields["RedirectURI"]))))
	default:
		out.Failed("", fmt.Errorf("your Hyphanet node could not fetch %s%s (GetFailed, code %d)", q.what, m.said(), code))
	}
}

// shorter reads the node's answer that a key has more behind it than anything was
// inserted under (code 11, "too many path components"): a link CHK@…,…,…/name.bin to a
// file that was inserted without a name, as people pass keys on. The node then names the
// key the file is at, and its own pages go there by themselves (FProxyToadlet at build
// 1507: a redirect for every failure that names a key). So strata asks that key too,
// once, and the copy stands at the link as it was given. Only the same key with less
// behind it is asked: for a CHK the same numbers and no more of a path, for any other
// type the text that was sent, cut at a slash.
func (q *question) shorter(m message) (key, bool) {
	if m.code() != 11 || q.shortened {
		return key{}, false
	}
	k, err := readKey(m.fields["RedirectURI"])
	if err != nil || len(k.ask) >= len(q.key.ask) {
		return key{}, false
	}
	same := strings.HasPrefix(q.key.ask, k.ask+"/")
	if q.key.chk != nil {
		_, path, _ := strings.Cut(k.ask, "/")
		_, had, _ := strings.Cut(q.key.ask, "/")
		same = bytes.Equal(k.chk, q.key.chk) && (path == "" || strings.HasPrefix(had, path+"/"))
	}
	return k, same
}

// progress keeps what a SimpleProgress says and traces sparsely: once when the number of
// blocks is final, and then at each quarter.
func (q *question) progress(m message, out sdk.Sink) {
	needed, err1 := strconv.ParseInt(m.fields["Required"], 10, 64)
	got, err2 := strconv.ParseInt(m.fields["Succeeded"], 10, 64)
	if err1 != nil || err2 != nil || needed <= 0 || needed > maxBlocks || got < 0 || got > maxBlocks {
		return // no count of blocks a file has
	}
	q.needed, q.got = needed, got
	if m.fields["FinalizedTotal"] != "true" {
		return
	}
	if !q.finalized {
		q.finalized = true
		q.atFinal = q.got
		q.quarter = q.got*4/q.needed + 1
		sdk.Tracef(out, "< %s: it is there in blocks: needed %d, at the node %d", q.id, q.needed, q.got)
		return
	}
	if q.quarter <= 3 && q.got*4 >= q.quarter*q.needed {
		q.quarter = q.got*4/q.needed + 1
		sdk.Tracef(out, "< %s: %d of %d blocks", q.id, q.got, q.needed)
	}
}

// blocks says how far a fetch came, for a question that was not finished.
func (q *question) blocks() string {
	if !q.finalized {
		return ""
	}
	return fmt.Sprintf(" (%d of %d blocks)", q.got, q.needed)
}

// size returns the length of the copy, or 0 where the node told none. A length counts
// only once the node fetches the file itself (finalized): on the way to a file that lies in
// a container of a site, the node states the length of the container.
func (q *question) size() int64 {
	if !q.finalized {
		return 0
	}
	return q.stated
}

// told says what the node told about a copy on the way.
func (q *question) told() string {
	var parts []string
	if q.size() > 0 {
		parts = append(parts, fmt.Sprintf("%d bytes", q.size()))
	}
	if len(q.hashes) > 0 {
		parts = append(parts, fmt.Sprintf("hashes of the insert: %d", len(q.hashes)))
	}
	if len(parts) == 0 {
		return "; the insert states neither a length nor a hash"
	}
	return "; " + strings.Join(parts, ", ")
}

// hashes reads an ExpectedHashes. A value that is not a hash of its length is left out.
func hashes(m message) []sdk.Name {
	var names []sdk.Name
	for _, h := range hashFields {
		value := strings.ToLower(m.fields[h.field])
		if raw, err := hex.DecodeString(value); err == nil && len(raw) == h.bytes {
			names = append(names, sdk.Name{Scheme: h.scheme, Value: value})
		}
	}
	return names
}
