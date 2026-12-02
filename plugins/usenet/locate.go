package usenet

// Locate: who has exactly these bytes? Usenet cannot be asked that, so the answer is put
// together from posts.
//
//  1. The posts strata showed before come back in File.Known with their memo, and links the
//     user supplied with their locator. Every server is asked for a sample of each post's
//     articles with STAT: a server that has them all holds the copy (Found); one that
//     answers 430 for an article it showed before has lost it (Gone); one that has none of
//     the known posts holds nothing (Nothing). That is the measurement the ledger keeps.
//  2. New posts are looked for by the file's name: in the newest headers of the groups the
//     user names (discover.go) and at the indexers (newznab.go). Posts found in a group
//     are asked for on every server like the known ones.
//  3. What a post asserts about its bytes is read once from small articles (proof.go).
//
// A release an indexer lists stays a name: its articles are in its NZB file, and fetching
// that is a counted download which only the user starts (handoff.go). An indexer without a
// hit, a group without the file and a server that could not be asked prove nothing.

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	scanPatience  = 12 * time.Second // for looking through the groups
	proofPatience = 8 * time.Second  // for reading proofs
)

func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	set := readSetup(n.host.Settings())
	if set.rows == 0 {
		return fmt.Errorf("%w: add a news server to ask Usenet", sdk.ErrNotReady)
	}
	set.report(out)
	limit := f.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	label := strings.TrimSpace(f.Label)
	posts, leads := knownPosts(f.Known, out)
	scanning := label != "" && len(set.groups) > 0
	forServers := len(set.servers) > 0 && (len(posts.list) > 0 || len(leads) > 0 || scanning)
	forIndexers := label != "" && len(set.indexers) > 0
	if !forServers && !forIndexers {
		switch {
		case len(set.servers) == 0: // the rows that cannot be used were reported above
		case label == "":
			out.Trace("Nothing to ask: strata knows no post of this file, and the file's name, which is all Usenet " +
				"can be searched by, is kept private.")
		default:
			out.Trace("Nothing to ask: strata knows no post of this file yet, and a news server alone cannot be " +
				"searched. Name newsgroups to look through, add an indexer, or give the file a news: link.")
		}
		return nil
	}

	// Copies on servers come first: half of what the core will use is theirs when both
	// kinds of source are asked.
	fromIndexers := 0
	if forIndexers {
		fromIndexers = limit
		if forServers {
			fromIndexers = limit / 2
		}
	}
	var asking sync.WaitGroup
	for _, x := range set.indexers {
		if forIndexers {
			asking.Go(func() {
				defer contain(out, x.id)
				n.candidates(ctx, x, f, label, max(1, fromIndexers/len(set.indexers)), out)
			})
		}
	}
	if forServers {
		asking.Go(func() {
			defer contain(out, "") // a fault between the stages is no single server's
			v := &survey{n: n, out: out, set: set, posts: posts, left: limit - fromIndexers}
			v.run(ctx, leads, label, scanning)
		})
	}
	asking.Wait()
	return ctx.Err()
}

// candidates asks one indexer for releases with the file's name and reports them, those
// closest to the file's size first. They carry no names: the core marks them as matched by
// name only.
func (n *network) candidates(ctx context.Context, x indexer, f sdk.File, label string, share int, out sdk.Sink) {
	releases, err := n.search(ctx, x, out, searchWords(label))
	if err != nil {
		out.Failed(x.id, err)
		return
	}
	if len(releases) == 0 {
		sdk.Unsure(out, x.id) // searched by the file's name, without a hit: an index proves nothing
	}
	if f.Size > 0 {
		distance := func(r release) int64 {
			if r.size <= 0 {
				return 1<<63 - 1
			}
			return max(r.size-f.Size, f.Size-r.size)
		}
		sort.SliceStable(releases, func(i, j int) bool { return distance(releases[i]) < distance(releases[j]) })
	}
	for i, r := range releases {
		if i == share {
			sdk.Tracef(out, "%s: %d more releases are not shown", x.name, len(releases)-share)
			break
		}
		out.Found(r.sighting(x))
	}
}

// searchWords turns a file name into the words an indexer is searched by: the name without
// its extension, cut at everything that is not a letter or digit. Indexers list releases,
// which carry the name of a file without its extension, and read "-" as "not".
func searchWords(label string) string {
	stem := label
	if dot := strings.LastIndexByte(label, '.'); dot > 0 && len(label)-dot <= 6 && strings.IndexFunc(label[dot+1:], func(r rune) bool { return !alphanumeric(r) }) < 0 {
		stem = label[:dot]
	}
	if words := strings.FieldsFunc(stem, func(r rune) bool { return !alphanumeric(r) }); len(words) > 0 {
		return strings.Join(words, " ")
	}
	return label
}

// roster is the posts of one survey, each once, in the order they became known.
type roster struct {
	list []*post
	byID map[string]*post
}

// add puts a post on the roster, or adds what it knows to the post already there.
func (r *roster) add(p *post) *post {
	if known := r.byID[p.id()]; known != nil {
		known.absorb(p)
		return known
	}
	r.byID[p.id()] = p
	r.list = append(r.list, p)
	return p
}

// absorb adds what another record of the same post knows.
func (p *post) absorb(o *post) {
	if o.total > p.total || (o.total == p.total && len(o.parts) > len(p.parts)) {
		p.parts, p.listed, p.total = o.parts, o.listed, o.total
	}
	if p.subject == "" {
		p.subject, p.poster = o.subject, o.poster
	}
	if p.name == "" {
		p.name = o.name
	}
	if p.date.IsZero() {
		p.date = o.date
	}
	if len(p.groups) == 0 {
		p.groups = o.groups
	}
	if o.proved && !p.proved {
		if o.name != "" {
			p.name = o.name
		}
		p.size, p.md5, p.crc, p.proved = o.size, o.md5, o.crc, true
	}
	if p.par2 == nil {
		p.par2 = o.par2
	}
}

// knownPosts reads File.Known: the posts strata showed before, by their memo, and the
// links the user supplied. A release an indexer listed is not among them: it is searched
// for again, not re-checked.
func knownPosts(known []sdk.Sighting, out sdk.Sink) (posts *roster, leads []numbered) {
	posts = &roster{byID: map[string]*post{}}
	left := 0
	for _, k := range known {
		if _, isRelease := parseRelease(k.Locator); isRelease {
			continue
		}
		if lead, isNumbered := parseNNTP(k.Locator); isNumbered {
			if len(leads) < maxPosts {
				leads = append(leads, lead)
			}
			continue
		}
		id, isArticle := parseNews(k.Locator)
		if !isArticle {
			sdk.Tracef(out, "The link %s names no article and cannot be checked.", shorten(tidy(k.Locator), 120))
			continue
		}
		p := readMemo(k.Memo, id)
		if p == nil {
			p = &post{total: 1, listed: true, parts: []part{{number: 1, id: id}}}
		}
		if posts.byID[id] == nil && len(posts.list) == maxPosts {
			left++
			continue
		}
		p = posts.add(p)
		p.known = true
		switch {
		case p.via != "":
		case k.Via != "": // a copy that a link led to
			p.via = k.Via
		case k.Source == "": // the link itself, which carries nothing but its address
			p.via = k.Locator
		}
		if k.Source != "" {
			if p.holders == nil {
				p.holders = map[string]bool{}
			}
			p.holders[k.Source] = true
		}
	}
	if left > 0 {
		sdk.Tracef(out, "%d more known copies are left for a later survey: one survey re-checks %d posts.", left, maxPosts)
	}
	return posts, leads
}

// survey is one Locate on the news servers.
type survey struct {
	n     *network
	out   sdk.Sink
	set   setup
	posts *roster
	left  int // sightings the core will still use
	asked []asked
}

// asked is one server in a survey.
type asked struct {
	srv    server
	tried  bool       // a connection was attempted
	s      *session   // nil before that, and once the server cannot be asked any more
	err    error      // why it could not be asked what the survey must know
	seen   []presence // what it said about each post of the roster
	denied int        // numbered articles it said it does not have
	looked bool       // it looked through the named groups for the file's name, to the end
}

// fail ends the questions to a server that could not answer one the survey depends on.
func (a *asked) fail(err error) {
	a.err = err
	a.hangUp()
}

func (a *asked) hangUp() {
	if a.s != nil {
		a.s.quit()
		a.s = nil
	}
}

// each runs do for every server that can still be asked, all at once.
func (v *survey) each(do func(a *asked)) {
	var all sync.WaitGroup
	for i := range v.asked {
		if a := &v.asked[i]; a.s != nil {
			all.Go(func() { a.guarded(do) })
		}
	}
	all.Wait()
}

// guarded runs do for the server. A fault in it fails this server alone: its conversation
// is in an unknown state and is only hung up.
func (a *asked) guarded(do func(a *asked)) {
	defer func() {
		if recovered := recover(); recovered != nil {
			if a.s != nil {
				a.s.lost = true
			}
			a.fail(broken(recovered))
		}
	}()
	do(a)
}

// run asks the servers in stages. Within a stage they are asked side by side; the stages
// follow each other because each needs what the one before found. A server is connected
// to only once there is something to ask it.
func (v *survey) run(ctx context.Context, leads []numbered, label string, scanning bool) {
	v.asked = make([]asked, len(v.set.servers))
	for i, srv := range v.set.servers {
		v.asked[i].srv = srv
	}
	defer v.each(func(a *asked) { a.hangUp() })
	if len(v.posts.list) > 0 || len(leads) > 0 {
		v.open(ctx)
	}
	for _, lead := range leads {
		v.resolve(lead)
	}
	if scanning {
		v.scan(ctx, label)
	}
	if len(v.posts.list) > 0 {
		v.open(ctx)
	}
	v.stat()
	v.prove()
	v.report()
}

// open connects to every server that was not tried yet, all at once.
func (v *survey) open(ctx context.Context) {
	var opening sync.WaitGroup
	for i := range v.asked {
		if a := &v.asked[i]; !a.tried {
			a.tried = true
			opening.Go(func() {
				a.guarded(func(a *asked) { a.s, a.err = v.n.dial(ctx, a.srv, v.out) })
			})
		}
	}
	opening.Wait()
}

// resolve asks the server an nntp: link names which article has that number there. From
// then on the article is a post like any other, asked for on every server.
func (v *survey) resolve(lead numbered) {
	for i := range v.asked {
		a := &v.asked[i]
		if !strings.EqualFold(a.srv.host, lead.host) {
			continue
		}
		if a.s == nil {
			return
		}
		_, _, carried, err := a.s.group(lead.group)
		id, found := "", false
		if err == nil && carried {
			id, found, err = a.s.numbered(lead.number)
		}
		switch {
		case err != nil:
			a.fail(err)
		case !found:
			a.denied++
		default:
			p := v.posts.add(&post{total: 1, listed: true, parts: []part{{number: 1, id: id}}})
			p.known = true
			if p.via == "" {
				p.via = lead.link
			}
		}
		return
	}
	sdk.Tracef(v.out, "The link %s names an article by its number on %s, which is not one of your news servers; "+
		"only that server can say which article it is.", shorten(tidy(lead.link), 120), shorten(tidy(lead.host), 80))
}

// scan looks through the newest headers of the named groups for posts with the file's
// name. One server is enough for that: the first that can.
func (v *survey) scan(ctx context.Context, label string) {
	for i := range v.asked {
		a := &v.asked[i]
		if !a.tried {
			a.tried = true
			a.s, a.err = v.n.dial(ctx, a.srv, v.out)
		}
		if a.s == nil {
			continue
		}
		found, carried, err := v.n.discover(a.s, v.set.groups, wanted(label))
		var late cut
		switch {
		case errors.As(err, &late):
			// Its time ran out: the groups looked through until then count, and nothing
			// is held against the server. A listing that was cut short ended the
			// conversation, so the articles are asked for on a new one.
			sdk.Tracef(v.out, "%s was %s: %v", a.srv.name, late.looked(), err)
			if a.s.lost {
				a.hangUp()
				a.tried = false
			}
			for _, p := range pair(found, label) {
				v.posts.add(p)
			}
			continue
		case err != nil && a.s.lost:
			a.fail(err)
			continue
		case err != nil: // it cannot list headers, but can still say which articles it has
			sdk.Tracef(v.out, "%s was not looked through: %v", a.srv.name, err)
			continue
		case !carried:
			continue // this server has none of the groups: the next one may
		}
		a.looked = true
		for _, p := range pair(found, label) {
			v.posts.add(p)
		}
		return
	}
}

// stat asks every server for a sample of the articles of every post.
func (v *survey) stat() {
	var ids []string
	ends := make([]int, len(v.posts.list)) // where each post's sample ends in ids
	for i, p := range v.posts.list {
		ids = append(ids, p.sample()...)
		ends[i] = len(ids)
	}
	v.each(func(a *asked) {
		start := 0
		for i, p := range v.posts.list {
			a.s.sent(fmt.Sprintf("STAT <%s>%s%s", ids[start], andMore(ends[i]-start-1), named(p)))
			start = ends[i]
		}
		found, err := a.s.stat(ids)
		if err != nil {
			a.fail(err)
			return
		}
		a.seen = make([]presence, len(v.posts.list))
		start = 0
		for i, p := range v.posts.list {
			gone := 0
			for _, state := range found[start:ends[i]] {
				if state == absent {
					gone++
				}
			}
			a.seen[i] = there
			if gone > 0 {
				a.seen[i] = absent
			}
			a.s.got(tally(ends[i]-start, gone) + named(p))
			start = ends[i]
		}
	})
}

func andMore(n int) string {
	if n < 1 {
		return ""
	}
	return fmt.Sprintf(" and %d more", n)
}

// named names a post in the trace, if strata knows what it is called.
func named(p *post) string {
	if p.title() == "" {
		return ""
	}
	return fmt.Sprintf(" of %q", shorten(p.title(), 80))
}

// tally says in words what a server answered about the sampled articles of a post.
func tally(asked, gone int) string {
	switch {
	case gone == 0 && asked == 1:
		return "has the article"
	case gone == 0:
		return fmt.Sprintf("has all %d articles asked for", asked)
	case asked == 1:
		return "does not have the article"
	default:
		return fmt.Sprintf("does not have %d of the %d articles asked for", gone, asked)
	}
}

// prove reads what posts assert about their bytes, each from the first server that has
// the post. A proof is optional: a server that fails here has still answered the survey.
func (v *survey) prove() {
	until := v.n.host.Now().Add(proofPatience)
	budget := maxProofs
	for i, p := range v.posts.list {
		if p.proved {
			continue
		}
		for j := range v.asked {
			a := &v.asked[j]
			if a.s == nil || a.seen == nil || a.seen[i] != there {
				continue
			}
			a.s.until = until // out of time, what is not proved now is proved in a later survey
			budget -= v.n.prove(a.s, p, budget)
			a.s.until = time.Time{}
			if a.s.lost {
				a.hangUp()
			}
			break
		}
	}
}

// report states what every server said: which posts it holds, which known ones it lost,
// and that it holds nothing when it denied every post strata knew and showed no other.
// A server that was asked and has none of that to say is reported as asked (sdk.Unsure).
func (v *survey) report() {
	for i := range v.asked {
		a := &v.asked[i]
		if a.err != nil {
			v.out.Failed(a.srv.id, a.err)
			continue
		}
		if a.seen == nil {
			continue // the survey was cut short before this server was asked
		}
		holds, denied := 0, a.denied
		for j, p := range v.posts.list {
			switch a.seen[j] {
			case there:
				holds++
				if v.left > 0 {
					v.left--
					v.out.Found(p.sighting(a.srv, v.n.host.Now()))
				}
			case absent:
				if p.holders[a.srv.id] {
					v.out.Gone(a.srv.id, p.locator())
				}
				if p.known {
					denied++
				}
			}
		}
		switch {
		case holds > 0:
		case denied > 0:
			v.out.Nothing(a.srv.id)
		case a.looked || len(v.posts.list) > 0:
			// It looked through its groups without the file, or lacks a post strata never
			// saw on it: asked, and neither a copy nor a "no" that counts.
			sdk.Unsure(v.out, a.srv.id)
		}
	}
}
