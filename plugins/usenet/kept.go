package usenet

// What the plugin keeps from one call to the next and from one run of strata to the next:
// through its host (Host.Store, Host.Load) and in no variable, so that it remembers the
// same linked into strata, built as a file, and after a restart. Five things:
//
//   - an indexer's wish for quiet (newznab.go), so that a restart does not make strata rude;
//   - a news server's, where it let nobody in (nntp.go);
//   - the newest headers of a group as one server numbers them (discover.go), so that the
//     next question reads only what came since;
//   - the group at which looking through groups ran out of time (discover.go), so that the
//     next question begins there and the groups named last are reached too;
//   - what the small proofs of a post said (proof.go), so that no article is read twice.
//
// Each is a memory and no record: the plugin answers the same without it, only slower or
// less politely. So every value has a time to end and begins with its version, and is read
// back as a stranger's: one that was cut short, is of another version, or says what this
// plugin would not have written is nothing kept. A store that cannot be read, or that
// takes no more, costs a line in the trace and the reading again, never an answer.
//
// No value and no key holds a password, an API key or an indexer's address, which may
// carry one: such an address goes into a key only through SHA-256.

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

// keptVersion is the form of the values below that are JSON. A value of another version
// is nothing kept.
const keptVersion = 1

// How long each kind is kept, and how much of it.
const (
	// A wish for quiet is kept until it ends, and for a day at most (sdk.QuietLimit): an
	// indexer counts its allowance by the day, so no honest wish reaches further.

	// A header listing is kept for 30 days after it was last brought up to date: longer
	// than the seven days after which strata checks a file again, so that the next rounds
	// find it. What it is worth is the headers still among a group's newest 5000: in a
	// quiet group months of posts, which cost a server some megabytes and a question most
	// of its time to list again; in a busy one nothing after an hour, and then it only
	// lies there until the next question writes over it.
	windowKept = 30 * 24 * time.Hour

	// A proof is kept for 90 days. An article never changes under its Message-ID, so a
	// proof stays true; what ends is its use. A copy the ledger holds carries its proof in
	// its memo. Only a post the core did not keep is found anew at every check of its
	// file, for as long as it is among a group's newest headers or behind a link, and
	// reading it again costs one or two articles of up to 1 MiB, which a provider that
	// sells by volume counts, out of the four one survey may read.
	proofKept = 90 * 24 * time.Hour

	// A listing is written as gzip and cut at the store's bound for one value: its oldest
	// headers are left out and read again at the next question. Eight groups of one
	// server then take 8 MiB at most of the 32 MiB the plugin may keep in all.
	windowBytes = sdk.StoreValueLimit
	windowPlain = 16 << 20      // the most a listing may unpack to: twice what one is read from
	wordsKept   = 4 * lineLimit // a header field is a line at most, and grows when it is made UTF-8

	// Proofs lie in 64 keys of at most 64 posts and 64 KiB each, a post's key chosen by
	// its Message-ID; where a key is full, the proof read longest ago makes room. A key
	// for each post would be simpler and has no bound: nothing lists a plugin's keys, and
	// the 4096 a plugin may hold would fill with proofs until no wish for quiet could be
	// kept. So proofs take 4 MiB at most, and two calls that prove posts of one key at
	// the same moment can lose one proof, which is then read again.
	proofKeys   = 64
	keyProofs   = 64
	proofsBytes = 64 << 10
)

// keptKey makes the key of one kind of value for what the identity names. The identity is
// hashed: a key is short whatever a row is called, and tells nothing of an address.
func keptKey(kind string, identity ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(identity, "\x00")))
	return kind + "/" + hex.EncodeToString(sum[:])
}

// kept returns what lies under key, and nil where nothing does. A store that cannot be
// read counts as empty, and the trace says so: nothing kept is needed for an answer.
func (n *network) kept(out sdk.Sink, key, what string) []byte {
	value, err := n.host.Load(key)
	if err != nil {
		sdk.Tracef(out, "What strata kept of %s cannot be read (%v): it asks as if for the first time.", what, err)
		return nil
	}
	return value
}

// keep stores value under key until a time. A store that refuses costs the next question
// its speed or its manners, and the trace says so.
func (n *network) keep(out sdk.Sink, key, what string, value []byte, until time.Time) {
	if err := n.host.Store(key, value, until); err != nil {
		sdk.Tracef(out, "strata could not keep %s for the next time (%v).", what, err)
	}
}

// write returns a value as JSON. "<" and ">" stand in most subjects and posters.
func write(value any) []byte {
	var text bytes.Buffer
	encoder := json.NewEncoder(&text)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil // nothing here holds what JSON cannot write
	}
	return bytes.TrimSuffix(text.Bytes(), []byte("\n"))
}

// seconds writes a date as seconds since 1970, and no date as nothing.
func seconds(date time.Time) *int64 {
	if date.IsZero() {
		return nil
	}
	unix := date.Unix()
	return &unix
}

// dated reads what seconds wrote. Only a year of four digits can stand in an article.
func dated(unix *int64) (date time.Time, ok bool) {
	if unix == nil {
		return time.Time{}, true
	}
	date = time.Unix(*unix, 0).UTC()
	return date, date.Year() >= 0 && date.Year() <= 9999 && !date.IsZero()
}

// worded says text is as the plugin writes a subject, a poster or a name (text.go, tidy):
// on one line, valid UTF-8, no longer than limit bytes.
func worded(text string, limit int) bool {
	if len(text) > limit || !utf8.ValidString(text) || strings.TrimSpace(text) != text {
		return false
	}
	for i := 0; i < len(text); i++ {
		if c := text[i]; c < 0x20 || c == 0x7F {
			return false
		}
	}
	return true
}

// A wish for quiet is kept by sdk.Rest and read by sdk.Resting, as every network keeps one:
// key "quiet/<SHA-256 of who asked>", value JSON {"v":1,"until":<seconds since 1970>}, a day
// at most. Who asked is the indexer row and the address of its API: a row that was given
// another address is another indexer and inherits no wish.

func quietWho(x indexer) string { return x.id + "\x00" + x.api }

// quiet returns how much longer an indexer asked to be left alone, and 0 where it did not
// or the time has passed. A store that cannot be read counts as no wish, and the trace
// says so.
func (n *network) quiet(x indexer, out sdk.Sink) time.Duration {
	wait, err := sdk.Resting(n.host, quietWho(x))
	if err != nil {
		sdk.Tracef(out, "What strata kept of the wish of %s for quiet cannot be read (%v): it asks as if for the first time.", x.name, err)
	}
	return wait
}

// hush notes that an indexer is to be left alone for a time. A wish it made before and
// that reaches further stands.
func (n *network) hush(x indexer, wait time.Duration, out sdk.Sink) {
	n.keeping.Lock()
	defer n.keeping.Unlock()
	if err := sdk.Rest(n.host, quietWho(x), wait); err != nil {
		sdk.Tracef(out, "strata could not keep the wish of %s for quiet for the next time (%v).", x.name, err)
	}
}

// A news server's wish for quiet, kept like an indexer's. Who asked is the server row and
// its address: what a server says about an account's connections is that row's, and a
// row that was given another address is another server.

func serverWho(srv server) string { return srv.id + "\x00" + srv.addr() }

// serverRest is how long a news server is left alone that let nobody in. NNTP names no
// time: a server that is full greets with 400 and hangs up (RFC 3977, section 5.1.1), and
// a provider that counts an account's connections says "too many". A minute spares it
// the next question's knock, and is short enough that a connection that came free is
// found again soon.
const serverRest = time.Minute

// resting returns how much longer a news server wants to be left alone.
func resting(host sdk.Host, srv server, out sdk.Sink) time.Duration {
	wait, err := sdk.Resting(host, serverWho(srv))
	if err != nil {
		sdk.Tracef(out, "What strata kept of the wish of %s for quiet cannot be read (%v): it asks as if for the first time.", srv.host, err)
	}
	return wait
}

// rest notes that the server of a conversation let nobody in.
func (s *session) rest() {
	if err := sdk.Rest(s.host, serverWho(s.srv), serverRest); err != nil {
		sdk.Tracef(s.out, "strata could not keep the wish of %s for quiet for the next time (%v).", s.srv.host, err)
	}
}

// Where looking through groups stopped. Key "turn/<SHA-256 of the server row and the
// server's address>", value JSON {"v":1,"group":"<name>"}: the group the last question on
// that server ran out of time at, which the next one begins with. Kept as long as a
// listing: after that, files are no longer checked often enough for the order to matter.

type keptTurn struct {
	V     int    `json:"v"`
	Group string `json:"group"`
}

func turnKey(srv server) string { return keptKey("turn", srv.id, srv.addr()) }

// beginAt returns which of the groups to begin with: the one the last question on this
// server stopped at, and the first where nothing is kept or that group is no longer named.
func (n *network) beginAt(s *session, groups []string) int {
	var k keptTurn
	if json.Unmarshal(n.kept(s.out, turnKey(s.srv), "where it stopped looking through groups"), &k) != nil || k.V != keptVersion {
		return 0
	}
	return max(slices.Index(groups, k.Group), 0)
}

// stoppedAt notes the group a question ran out of time at, and with no group that the
// last question got through them all.
func (n *network) stoppedAt(s *session, group string) {
	var value []byte // an empty value removes the key
	if group != "" {
		value = write(keptTurn{V: keptVersion, Group: group})
	}
	n.keep(s.out, turnKey(s.srv), "where it stopped looking through groups", value, n.host.Now().Add(windowKept))
}

// The newest headers of a group. Key "window/<SHA-256 of the server row, the server's
// address and the group>": article numbers are one server's own, so a row that was given
// another address finds no listing of the old one.
//
// The value is gzip over lines of fields that tabs divide, as a server lists headers: the
// version; then the row, the server as host:port, the group, when it was stored, and the
// lowest and the highest article number it covers; then one line for each header: number,
// subject, poster, date, Message-ID, bytes. Times are seconds since 1970, no date is an
// empty field. A subject and a poster hold no tab and no line break (text.go, tidy). JSON
// would say the same and is much slower for a plugin file to read.
const windowVersion = "strata usenet headers 1"

func windowKey(srv server, group string) string {
	return keptKey("window", srv.id, srv.addr(), group)
}

// recallWindow returns the listing kept of a group on the server of a conversation, and
// an empty one where nothing usable is kept.
func (n *network) recallWindow(s *session, group string) window {
	value := n.kept(s.out, windowKey(s.srv, group), "the headers of "+group)
	if len(value) == 0 {
		return window{}
	}
	unpacking, err := gzip.NewReader(bytes.NewReader(value))
	if err != nil {
		return window{}
	}
	// The checksum at the end of gzip is read with the last byte: a value cut short fails.
	plain, err := io.ReadAll(io.LimitReader(unpacking, windowPlain+1))
	if err != nil || len(plain) > windowPlain {
		return window{}
	}
	version, rest, _ := strings.Cut(string(plain), "\n")
	head, rest, _ := strings.Cut(rest, "\n")
	about := strings.Split(head, "\t")
	if version != windowVersion || len(about) != 6 || about[0] != s.srv.id || about[1] != s.srv.addr() || about[2] != group {
		return window{}
	}
	at, atErr := strconv.ParseInt(about[3], 10, 64)
	from, fromErr := strconv.ParseInt(about[4], 10, 64)
	high, highErr := strconv.ParseInt(about[5], 10, 64)
	if atErr != nil || fromErr != nil || highErr != nil || from < 1 || high < from {
		return window{}
	}
	w := window{from: from, high: high, at: time.Unix(at, 0)}
	last := from - 1
	for rest != "" {
		var line string
		line, rest, _ = strings.Cut(rest, "\n")
		fields := strings.Split(line, "\t")
		if len(fields) != 6 || len(w.articles) == overviewWindow {
			return window{}
		}
		a := article{subject: fields[1], poster: fields[2], id: fields[4]}
		var numberErr, dateErr, bytesErr error
		a.number, numberErr = strconv.ParseInt(fields[0], 10, 64)
		a.bytes, bytesErr = strconv.ParseInt(fields[5], 10, 64)
		if fields[3] != "" {
			var unix int64
			unix, dateErr = strconv.ParseInt(fields[3], 10, 64)
			var isDate bool
			if a.date, isDate = dated(&unix); !isDate {
				return window{}
			}
		}
		if numberErr != nil || dateErr != nil || bytesErr != nil || a.number <= last || a.number > high || a.bytes < 0 ||
			!validID(a.id) || !worded(a.subject, wordsKept) || !worded(a.poster, wordsKept) {
			return window{}
		}
		last = a.number
		w.articles = append(w.articles, a)
	}
	return w
}

// keepWindow stores the listing of a group. One that does not fit into a value loses its
// oldest headers, and says from which number on it holds: the rest is read again.
func (n *network) keepWindow(s *session, group string, w window) {
	now := n.host.Now()
	if strings.ContainsAny(s.srv.id+s.srv.addr(), "\t\n") {
		return // a row that cannot be written down here; none is called so
	}
	for articles, from := w.articles, w.from; ; {
		plain := make([]byte, 0, 256*len(articles)+256)
		plain = fmt.Appendf(plain, "%s\n%s\t%s\t%s\t%d\t%d\t%d\n", windowVersion, s.srv.id, s.srv.addr(), group, now.Unix(), from, w.high)
		for _, a := range articles {
			plain = strconv.AppendInt(plain, a.number, 10)
			plain = append(append(append(append(plain, '\t'), a.subject...), '\t'), a.poster...)
			plain = append(plain, '\t')
			if unix := seconds(a.date); unix != nil {
				plain = strconv.AppendInt(plain, *unix, 10)
			}
			plain = append(append(append(plain, '\t'), a.id...), '\t')
			plain = append(strconv.AppendInt(plain, a.bytes, 10), '\n')
		}
		// Packed for speed: a plugin file computes slowly, and the fastest level packs
		// nearly as small as the smallest.
		var packed bytes.Buffer
		packing, _ := gzip.NewWriterLevel(&packed, gzip.BestSpeed) // the level is one gzip has
		packing.Write(plain)                                       // into memory: it cannot fail
		packing.Close()
		over := max(float64(packed.Len())/windowBytes, float64(len(plain))/windowPlain)
		if over <= 1 {
			n.keep(s.out, windowKey(s.srv, group), "the headers of "+group, packed.Bytes(), now.Add(windowKept))
			return
		}
		// Headers are of about one length, so the share that fits is known nearly; a
		// tenth less of it makes the next attempt the last one as a rule.
		fits := int(float64(len(articles)) / over * 0.9)
		if fits < 1 {
			return // one header that fills a value: nothing worth keeping
		}
		articles = articles[len(articles)-fits:]
		from = articles[0].number
	}
}

// forgetWindow removes the listing of a group the server no longer has articles of.
func (n *network) forgetWindow(s *session, group string) {
	n.keep(s.out, windowKey(s.srv, group), "the headers of "+group, nil, time.Time{})
}

// What the proofs of a post said. Key "proofs/<00 to 63>", chosen by the SHA-256 of the
// Message-ID of the post's first article; the value lists posts, each under that
// Message-ID in full, so that no two posts can be taken for one.

type keptProofs struct {
	V     int         `json:"v"`
	Posts []keptProof `json:"posts"` // the one read longest ago first
}

type keptProof struct {
	ID    string      `json:"i"`           // Message-ID of the post's first article
	Until int64       `json:"u"`           // when it ends, seconds since 1970
	Name  string      `json:"n,omitempty"` // the file name the post gives itself
	Size  int64       `json:"z,omitempty"`
	MD5   string      `json:"m,omitempty"`
	CRC   string      `json:"c,omitempty"`
	Index string      `json:"x,omitempty"` // Message-ID of the PAR2 index the post showed when it was proved
	Part  int         `json:"q,omitempty"` // set with Total where the one article known is a part of a larger post
	Total int         `json:"t,omitempty"`
	Head  *keptHeader `json:"h,omitempty"` // set where nothing but the Message-ID was known of the post
}

// keptHeader is what the header of an article said that was known by its Message-ID alone.
type keptHeader struct {
	Subject string   `json:"s,omitempty"`
	Poster  string   `json:"p,omitempty"`
	Date    *int64   `json:"d,omitempty"`
	Groups  []string `json:"g,omitempty"`
	Bytes   int64    `json:"b,omitempty"`
}

// The longest words a kept proof holds, as a memo holds them (post.go). A post with longer
// ones is not kept, and so read again: cut short it would answer otherwise than when read.
const (
	subjectKept = 500
	posterKept  = 200
	nameKept    = 300
)

func proofsKey(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "proofs/" + string([]byte{'0' + sum[0]%proofKeys/10, '0' + sum[0]%proofKeys%10})
}

// valid says the proof is one this plugin could have written.
func (k keptProof) valid() bool {
	if !validID(k.ID) || k.Until <= 0 || k.Size < 0 || !worded(k.Name, nameKept) ||
		(k.MD5 != "" && !isHex(k.MD5, 32)) || (k.CRC != "" && !isHex(k.CRC, 8)) || (k.Index != "" && !validID(k.Index)) {
		return false
	}
	if (k.Part != 0 || k.Total != 0) && (k.Part < 1 || k.Total < 2 || k.Part > k.Total) {
		return false
	}
	if h := k.Head; h != nil {
		if _, isDate := dated(h.Date); !isDate || !worded(h.Subject, subjectKept) || !worded(h.Poster, posterKept) ||
			h.Bytes < 0 || len(h.Groups) > 4 || slices.ContainsFunc(h.Groups, func(g string) bool { return !validGroup(g) }) {
			return false
		}
	}
	return true
}

// keptProofs returns the proofs under one key that have not passed their time.
func (n *network) keptProofs(key string, out sdk.Sink, now time.Time) []keptProof {
	var k keptProofs
	if json.Unmarshal(n.kept(out, key, "what posts assert"), &k) != nil || k.V != keptVersion || len(k.Posts) > keyProofs ||
		slices.ContainsFunc(k.Posts, func(p keptProof) bool { return !p.valid() }) {
		return nil
	}
	return slices.DeleteFunc(k.Posts, func(p keptProof) bool { return p.Until <= now.Unix() })
}

// recall applies the proofs of a post that were read before, and says whether there were
// any that hold for the post as it is known now. They do not where the post now shows a
// PAR2 index that was not there to read then, nor between a post known by its Message-ID
// alone and one a group listed: the two are proved from different articles.
func (n *network) recall(p *post, out sdk.Sink) bool {
	bare := p.bare()
	for _, k := range n.keptProofs(proofsKey(p.id()), out, n.host.Now()) {
		if k.ID != p.id() {
			continue
		}
		if (k.Head != nil) != bare || (p.index() != "" && p.index() != k.Index) {
			return false
		}
		if h := k.Head; h != nil {
			p.subject, p.poster, p.groups, p.parts[0].bytes = h.Subject, h.Poster, h.Groups, h.Bytes
			p.date, _ = dated(h.Date)
		}
		if k.Name != "" {
			p.name = k.Name
		}
		p.size, p.md5, p.crc, p.proved = k.Size, k.MD5, k.CRC, true
		if k.Total > 0 {
			p.partOf(k.Part, k.Total)
		}
		return true
	}
	return false
}

// remember keeps what the proofs of a post said. bare says that nothing but its
// Message-ID was known of the post before: then what its header said is kept too.
func (n *network) remember(p *post, bare bool, out sdk.Sink) {
	now := n.host.Now()
	k := keptProof{ID: p.id(), Until: now.Add(proofKept).Unix(), Name: p.name, Size: p.size, MD5: p.md5, CRC: p.crc, Index: p.index()}
	if len(p.parts) == 1 && !p.listed {
		k.Part, k.Total = p.parts[0].number, p.total
	}
	if bare {
		k.Head = &keptHeader{Subject: p.subject, Poster: p.poster, Date: seconds(p.date), Groups: p.groups, Bytes: p.parts[0].bytes}
	}
	if !k.valid() {
		return // words longer than a proof holds, or a date no article can carry
	}
	key := proofsKey(k.ID)
	n.keeping.Lock()
	defer n.keeping.Unlock()
	posts := slices.DeleteFunc(n.keptProofs(key, out, now), func(o keptProof) bool { return o.ID == k.ID })
	posts = append(posts, k)
	posts = posts[max(0, len(posts)-keyProofs):]
	for {
		value := write(keptProofs{V: keptVersion, Posts: posts})
		if len(value) <= proofsBytes || len(posts) == 1 {
			until := k.Until
			for _, o := range posts {
				until = max(until, o.Until)
			}
			n.keep(out, key, "what a post asserts", value, time.Unix(until, 0))
			return
		}
		posts = posts[1:]
	}
}
