// Package irc is the strata network for IRC, where bots offer files by the custom XDCC.
//
// IRC is chat through servers. A bot on such a server offers files as numbered packs and
// answers commands sent to it in private messages. strata asks a bot the user names what
// it offers: a search by words or by a file's name, and the facts of the few packs that
// carry that name (size, and an md5sum where the bot computed one). It never asks for a
// list, never asks for a file, opens no connection to a bot and says nothing in a channel.
//
// This file holds the manifest, the fan-out of a question over servers and what is
// reported for each row. row.go reads rows and writes locators; session.go holds one
// session at a server; pace.go says how fast strata speaks and how long it listens;
// xdcc.go holds the conversation with a bot; message.go reads a line and its text;
// quiet.go keeps who asked to be left alone.
package irc

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the IRC network.
var Plugin = sdk.Plugin{Manifest: manifest(), Open: open}

const (
	// botKind is the one kind of source row: an XDCC bot on an IRC server.
	botKind = "bot"
	// The fields of a bot row.
	serverField   = "server"
	secureField   = "encrypted"
	ownCertField  = "owncert"
	channelField  = "channel"
	botField      = "bot"
	nickField     = "nick"
	accountField  = "account"
	passwordField = "password"
	plainField    = "plain"
)

func manifest() sdk.Manifest {
	return sdk.Manifest{
		Contract: sdk.Contract,
		ID:       "irc",
		Version:  "0.1.0",
		Name:     "IRC (XDCC bots)",
		// "The IRC protocol has been developed on systems using the TCP/IP network protocol"
		// since 1988: RFC 1459 dates its first server to August of that year.
		Born: 1988,
		Summary: "Chat servers on which bots offer files as numbered packs, a custom called XDCC: strata asks a bot " +
			"you name what it offers, by words or by a file's name, and never asks it for a file.",
		Exposure: "The server of each bot you name sees your internet address, the nick strata takes there and every " +
			"line it sends; the bot and whoever runs the server read the words or the file's name you ask for, " +
			"and so does anyone on the way unless the connection is encrypted.",
		Search: true,
		Locate: []string{sdk.Label},
		Sources: []sdk.SourceKind{{
			Kind: botKind,
			Name: "XDCC bot",
			Summary: "A bot on an IRC server that offers files. strata names none: add the bots you know. A bot is " +
				"asked only when you ask, never in the background: servers and bots take a program that " +
				"comes back by itself for a flood.",
			Fields: []sdk.Field{
				{Key: serverField, Label: "Server", Kind: sdk.Text, Required: true,
					Help: "The IRC server's address, like irc.example.net; with a port if it is not the usual one, like irc.example.net:7000."},
				{Key: botField, Label: "Bot", Kind: sdk.Text, Required: true,
					Help: "The bot's nick on that server."},
				{Key: nickField, Label: "Nick for strata", Kind: sdk.Text, Required: true,
					Help: "The name strata takes on that server: any one word that nobody uses there."},
				{Key: channelField, Label: "Channel", Kind: sdk.Text,
					Help: "Only for a bot that answers nobody outside its channel, like #files: strata joins it and says nothing there."},
				{Key: secureField, Label: "Encrypted connection", Kind: sdk.Toggle, Default: "true",
					Help: "Leave on unless this server offers no encryption: without it, anyone on the way reads what you ask for."},
				{Key: ownCertField, Label: "Accept the server's own certificate", Kind: sdk.Toggle, Default: "false",
					Help: "Switch on for a server whose certificate no public authority vouches for: strata then takes the first one it is shown, and refuses another until that one ends."},
				{Key: accountField, Label: "Account", Kind: sdk.Text,
					Help: "Only where the server or the channel wants a registered nick: the name of your account there."},
				{Key: passwordField, Label: "Password", Kind: sdk.Secret,
					Help: "The account's password. It is sent only over an encrypted connection."},
				{Key: plainField, Label: "Allow login without encryption", Kind: sdk.Toggle, Default: "false",
					Help: "Leave off unless this server offers no encryption: with it on, your password can be read on the way."},
			},
			// No default rows: who runs a bot is unknown, and most of what bots offer is not
			// theirs to pass on.
		}},
		NeedsSource: true,
		// Only the servers the user named. A server names other servers and its users;
		// none of them is ever contacted.
		Reach: []string{"setting:" + botKind + "." + serverField},
		// Never asked while nobody watches. Every question is a session of a program on
		// somebody's chat network and some requests to a bot that counts them: iroffer
		// ignores an address that asks ten times, for longer each time, and networks ban
		// for automated requests. No network is known to admit a program which comes
		// back by itself, so strata asks when the user does.
		Pace: sdk.Pace{Unattended: false},
		// More than the 45 seconds every network has: see talkPatience for the sum.
		Patience: questionPatience,
	}
}

// network is IRC, switched on. It holds nothing between calls: every session is opened,
// held and ended inside one of them, and what lasts (a wish for quiet, a certificate) is
// kept through the host.
type network struct {
	sdk.Unsupported // no hand-off: strata asks no bot for a file, and makes no file that would
	host            sdk.Host
}

func open(h sdk.Host) (sdk.Network, error) { return &network{host: h}, nil }

// Search asks every switched-on bot for words and reports the packs each shows.
func (n *network) Search(ctx context.Context, q sdk.Query, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	words := clean(q.Text, sendLimit)
	if words == "" {
		return fmt.Errorf("%w: a bot is asked by words, and was given none", sdk.ErrUnsupported)
	}
	bots, err := n.bots(out)
	if err != nil {
		return err
	}
	most := share(q.Limit, len(bots))
	n.each(ctx, out, bots, talkPatience, func(s *session, here []bot) {
		asks := make([]*ask, len(here))
		for i, b := range here {
			asks[i] = &ask{b: b, s: s, words: words, most: most}
		}
		s.converse(asks)
		for _, a := range asks {
			a.reportSearch(out)
		}
	})
	return ctx.Err()
}

// Locate asks every switched-on bot for a pack of the file's name, and asks again about
// every copy its row reported before.
//
// A copy is looked for at the number its pack had, and by its name where another pack
// has that number now. A bot whose row has a new server or a new nick since, or reaches
// its server with or without encryption where it did the other, is another bot: the
// copies of the old one are left alone.
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	bots, err := n.bots(out)
	if err != nil {
		return err
	}
	label := f.Label
	if label != "" && !askable(label) {
		label = ""
		out.Trace("The file's name cannot be asked for in one line of IRC (it holds a line break or is no text, or begins or ends with a space): no bot is searched for it.")
	}
	var asked []bot
	plans := map[string][]*knownCopy{}
	left, seen := 0, map[[2]string]bool{}
	for _, k := range f.Known {
		id := [2]string{k.Source, k.Locator}
		if seen[id] {
			continue
		}
		seen[id] = true
		mine := false
		for _, b := range bots {
			if name, size, here := b.packOf(k.Locator); b.row.ID == k.Source && here {
				plans[b.row.ID] = append(plans[b.row.ID], &knownCopy{locator: k.Locator, name: name, size: size, number: readMemo(k.Memo)})
				mine = true
			}
		}
		if !mine {
			left++
		}
	}
	if left > 0 {
		sdk.Tracef(out, "%d known %s not re-checked: the bot that reported %s is switched off, gone, or its row names another server or bot now, or reaches the server another way.",
			left, plural(left, "copy is", "copies are"), plural(left, "it", "them"))
	}
	for _, b := range bots {
		if label != "" || len(plans[b.row.ID]) > 0 {
			asked = append(asked, b)
		}
	}
	if len(bots) > 0 && len(asked) == 0 {
		return fmt.Errorf("%w: a bot is asked by a file's name, and strata was given none it can ask by", sdk.ErrUnsupported)
	}
	most := share(f.Limit, len(asked))
	n.each(ctx, out, asked, talkPatience, func(s *session, here []bot) {
		asks := make([]*ask, len(here))
		for i, b := range here {
			asks[i] = &ask{b: b, s: s, label: label, known: plans[b.row.ID], most: most}
		}
		s.converse(asks)
		for _, a := range asks {
			a.reportFile(out)
		}
	})
	return ctx.Err()
}

// Check comes in at the server of every switched-on bot, joins the row's channel, and
// asks the server whether the bot is on (ISON): the bot itself is asked nothing.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	bots, err := n.bots(out)
	if err != nil {
		return err
	}
	n.each(ctx, out, bots, checkPatience, func(s *session, here []bot) {
		on, err := s.ison(here)
		for _, b := range here {
			switch {
			case err != nil:
				out.Failed(b.row.ID, err)
			case !on[fold(b.nick, s.ascii)]:
				out.Failed(b.row.ID, fmt.Errorf("%w: %s is not on %s right now", sdk.ErrUnreachable, clean(b.nick, nickLimit), s.l.name()))
			case b.channel != "" && !s.members[fold(b.channel, s.ascii)][fold(b.nick, s.ascii)]:
				s.note(fmt.Sprintf("%s is on, but not in %s: a bot that answers only whom it shares a channel with will not answer strata there", b.nick, b.channel))
			default:
				s.note(b.nick + " is on; strata asked it nothing")
			}
		}
	})
	return ctx.Err()
}

// ison asks the server which of the bots are on (RFC 1459 section 5.8): in one line, or in
// as many as their nicks need.
func (s *session) ison(bots []bot) (map[string]bool, error) {
	on := map[string]bool{}
	for len(bots) > 0 {
		line := "ISON"
		for len(bots) > 0 && len(line)+1+len(bots[0].nick) <= sendLimit {
			line, bots = line+" "+bots[0].nick, bots[1:]
		}
		if err := s.send(line); err != nil {
			return nil, err
		}
		for answered := false; !answered; {
			m, err := s.next(s.now().Add(stepPatience))
			if err != nil {
				return nil, s.refused(err, "did not say who is on")
			}
			if m.numeric() == 303 { // RPL_ISON
				s.got(m.shown(s.l))
				for _, nick := range strings.Fields(m.last()) {
					on[fold(nick, s.ascii)] = true
				}
				answered = true
			}
		}
	}
	return on, nil
}

// bots returns the rows that can be asked, and reports the others as failed. Without a
// row there is nobody to ask.
func (n *network) bots(out sdk.Sink) ([]bot, error) {
	rows := n.host.Settings().Of(botKind)
	if len(rows) == 0 {
		return nil, fmt.Errorf("%w: no XDCC bot is switched on; add one, or switch one on that you added", sdk.ErrNotReady)
	}
	var usable []bot
	for _, row := range rows {
		b, err := readBot(row)
		if err != nil {
			out.Failed(row.ID, fmt.Errorf("%w: %v", sdk.ErrNotReady, err))
			continue
		}
		usable = append(usable, b)
	}
	return usable, nil
}

// sideBySide is how many servers are asked at the same time.
const sideBySide = 8

// each holds one session for every way in at every server, and runs do in it with the
// bots that can be asked there. Servers are asked side by side, a few at a time. The
// rows of one server that come in the same way (nick, login, encryption) share one
// session, in which their bots are asked side by side; ways in that differ are taken one
// after another, because a server counts the connections of an address, and they share
// the time one server gets in a question.
func (n *network) each(ctx context.Context, out sdk.Sink, bots []bot, patience time.Duration, do func(*session, []bot)) {
	var servers []string
	logins := map[string][]login{}
	rows := map[login][]bot{}
	for _, b := range bots {
		addr := b.login.addr()
		if _, listed := logins[addr]; !listed {
			servers = append(servers, addr)
		}
		if _, listed := rows[b.login]; !listed {
			logins[addr] = append(logins[addr], b.login)
		}
		rows[b.login] = append(rows[b.login], b)
	}
	until := n.host.Now().Add(patience)
	var asking sync.WaitGroup
	side := make(chan struct{}, sideBySide)
	for _, server := range servers {
		asking.Go(func() {
			side <- struct{}{}
			defer func() { <-side }()
			for _, l := range logins[server] {
				func() {
					defer contain(out, rows[l])
					n.session(ctx, out, l, rows[l], until, do)
				}()
			}
		})
	}
	asking.Wait()
}

// session holds one session from the connection to QUIT. A bot that asked to be left
// alone is left alone here, where every request to a bot passes; where none is left to
// ask, the server is not connected to.
func (n *network) session(ctx context.Context, out sdk.Sink, l login, rows []bot, until time.Time, do func(*session, []bot)) {
	var here []bot
	asked := map[string]bool{}
	for _, b := range rows {
		if asked[b.who()] {
			// Two rows that name one bot would have it answer twice, and nobody could
			// tell whose answer a line is.
			out.Failed(b.row.ID, fmt.Errorf("%w: another row that is switched on names the same bot, %s on %s: one of the two is enough", sdk.ErrNotReady, clean(b.nick, nickLimit), l.name()))
			continue
		}
		asked[b.who()] = true
		if wait := resting(n.host, out, b.who(), b.nick); wait > 0 {
			sdk.Tracef(out, "%s on %s is not asked: it ignores strata, for another %s.", clean(b.nick, nickLimit), l.name(), wait)
			out.Failed(b.row.ID, sdk.Busy(wait, "%s ignores strata for another %s, because it was asked too often", clean(b.nick, nickLimit), wait))
			continue
		}
		here = append(here, b)
	}
	if len(here) == 0 {
		return
	}
	if !until.After(n.host.Now()) {
		// The ways in before this one used up what a server gets in one question: it is
		// not connected to again only to be told goodbye.
		failAll(out, here, fmt.Errorf("there was no time left to ask %s: %w", l.name(), context.DeadlineExceeded))
		return
	}
	s, err := n.connect(ctx, out, l, until)
	if err != nil {
		failAll(out, here, err)
		return
	}
	defer s.quit()
	defer func() {
		if recovered := recover(); recovered != nil {
			s.close()        // a session that broke the plugin is only hung up
			panic(recovered) // and the fault goes on to whoever guards this goroutine
		}
	}()
	if err := s.register(); err != nil {
		failAll(out, here, err)
		return
	}
	if err := s.welcome(); err != nil {
		failAll(out, here, err)
		return
	}
	var channels []string
	for _, b := range here {
		if b.channel != "" {
			channels = append(channels, b.channel)
		}
	}
	refusals, err := s.join(channels)
	if err != nil {
		failAll(out, here, err)
		return
	}
	var in []bot
	for _, b := range here {
		if refusal := refusals[fold(b.channel, s.ascii)]; b.channel != "" && refusal != nil {
			out.Failed(b.row.ID, refusal)
			continue
		}
		in = append(in, b)
	}
	if len(in) > 0 {
		do(s, in)
	}
}

// reportSearch reports what a bot showed for words.
func (a *ask) reportSearch(out sdk.Sink) {
	found := map[string]bool{}
	for _, n := range a.order {
		p := a.packs[n]
		locator := a.b.locator(p.shown, 0)
		if p.shown == "" || found[locator] {
			continue
		}
		found[locator] = true
		if a.room(len(found)) {
			out.Found(a.sighting(p, locator))
		}
	}
	a.noteShare(len(found))
	if a.more {
		a.s.note(clean(a.b.nick, nickLimit) + " says that more packs match than it shows; strata asks for no list")
	}
	switch {
	case a.err != nil:
		out.Failed(a.b.row.ID, a.err)
	case a.sent == 0:
		out.Failed(a.b.row.ID, fmt.Errorf("%s was asked nothing: the words do not fit one line of IRC", clean(a.b.nick, nickLimit)))
	case len(found) == 0 && a.cut:
		out.Failed(a.b.row.ID, fmt.Errorf("there was no time left to hear %s to the end: %w", clean(a.b.nick, nickLimit), context.DeadlineExceeded))
	case len(found) == 0:
		// "Sorry, nothing was found" is no proof: a bot shows only the packs this user
		// may see.
		sdk.Unsure(out, a.b.row.ID)
	}
}

// reportFile reports what a bot showed of a file: the known copies it showed again, under
// the locators they have, and every other pack of a name that was looked for.
func (a *ask) reportFile(out sdk.Sink) {
	a.match()
	found := map[string]bool{}
	report := func(p *pack, locator string) {
		if !found[locator] {
			found[locator] = true
			if a.room(len(found)) {
				out.Found(a.sighting(p, locator))
			}
		}
	}
	shownAgain := map[*pack]bool{}
	for _, k := range a.known {
		if k.pack != nil {
			shownAgain[k.pack] = true
			report(k.pack, k.locator)
		}
	}
	for _, n := range a.order {
		p := a.packs[n]
		switch {
		case shownAgain[p] || p.title() == "" || !a.looksFor(p.title()):
			continue
		case p.facts:
			report(p, a.b.locator(p.title(), p.size))
			continue
		}
		// A pack the bot showed by this name and stated no facts of. Where a known copy
		// of the name was not seen otherwise, this is that copy, seen again by its name.
		if a.noInfo == "" && !p.asked {
			a.s.note(fmt.Sprintf("%s was not asked for the size and md5sum of pack #%d: one question has room for the facts of %d packs, and only while there is time for the answer",
				clean(a.b.nick, nickLimit), p.number, infoMost))
		}
		locator := a.b.locator(p.title(), 0)
		for _, k := range a.known {
			if k.pack == nil && strings.EqualFold(k.name, p.title()) {
				k.pack, locator = p, k.locator
				break
			}
		}
		report(p, locator)
	}
	a.noteShare(len(found))
	if a.more {
		a.s.note(clean(a.b.nick, nickLimit) + " says that more packs match than it shows; strata asks for no list")
	}
	if a.noInfo != "" {
		hint := ""
		if strings.Contains(a.noInfo, "channel") && a.b.channel == "" {
			hint = "; name the bot's channel in its row, and strata joins it"
		}
		a.s.note(fmt.Sprintf("%s states no size and no md5sum (%s)%s", clean(a.b.nick, nickLimit), a.noInfo, hint))
	}
	for _, k := range a.known {
		if k.pack == nil && a.err == nil && !a.cut {
			a.missing(k)
		}
	}
	late := fmt.Errorf("there was no time left to hear %s to the end: %w", clean(a.b.nick, nickLimit), context.DeadlineExceeded)
	switch {
	case a.err != nil:
		out.Failed(a.b.row.ID, a.err)
	case len(found) > 0:
	case a.cut:
		out.Failed(a.b.row.ID, late)
	case a.sent == 0:
		out.Failed(a.b.row.ID, fmt.Errorf("%s was asked nothing: the file's name does not fit one line of IRC", clean(a.b.nick, nickLimit)))
	case a.noInfo != "" && len(a.searches) == 0:
		out.Failed(a.b.row.ID, fmt.Errorf("%s states no pack's facts (%s), and strata had no name to search it for", clean(a.b.nick, nickLimit), a.noInfo))
	default:
		sdk.Unsure(out, a.b.row.ID)
	}
}

// missing says what becomes of a known copy the bot did not show again: nothing ends it.
// It stays as it was last seen, and the row is "not sure".
//
// A bot's "Sorry, nothing was found" for the exact name of a pack it listed before
// (k.denied) is what it says when the pack was removed, when it was renamed, and when it
// is hidden from this user, in the same words;
// and a name the bot keeps in another encoding than it was asked in is not found
// either. That is no "no" of a holder about a copy, so it is never reported as Gone.
func (a *ask) missing(k *knownCopy) {
	said := "the bot could not be asked for it by its name"
	if k.denied {
		said = "the bot found nothing under its name"
	}
	a.s.note(fmt.Sprintf("%s no longer shows %s (%s); the copy stays as it was last seen, since a bot shows only the packs this user may see",
		clean(a.b.nick, nickLimit), clean(k.name, 120), said))
}

// looksFor says whether a name is one this question looks for: the file's, or that of a
// known copy.
func (a *ask) looksFor(name string) bool {
	if a.label != "" && strings.EqualFold(name, a.label) {
		return true
	}
	for _, k := range a.known {
		if strings.EqualFold(name, k.name) {
			return true
		}
	}
	return false
}

// sighting is the copy a pack stands for. It states what the bot said: the names are the
// bot's assertion, computed by it from the file it offers.
func (a *ask) sighting(p *pack, locator string) sdk.Sighting {
	found := sdk.Sighting{Source: a.b.row.ID, Locator: locator, Title: clean(p.title(), 255), Size: p.size,
		Holder: a.b.holder(), Copies: 1, Memo: memo(p.number)}
	if p.md5 != "" {
		found.Names = append(found.Names, sdk.Name{Scheme: "md5", Value: p.md5})
	}
	if p.crc32 != "" {
		found.Names = append(found.Names, sdk.Name{Scheme: "crc32", Value: p.crc32})
	}
	if len(found.Names) > 0 {
		found.Proof = sdk.Asserted
	}
	return found
}

// contain turns a fault while one server is asked into the failure of the rows asked
// there. The core guards the goroutine it calls a plugin on, but not the ones a plugin
// starts, where a panic would take strata down with it.
func contain(out sdk.Sink, rows []bot) {
	if fault := recover(); fault != nil {
		failAll(out, rows, fmt.Errorf("the irc plugin broke while asking (%v): a fault in the plugin, not in what was asked", fault))
	}
}

// failAll reports that the rows could not be asked.
func failAll(out sdk.Sink, rows []bot, err error) {
	for _, b := range rows {
		out.Failed(b.row.ID, err)
	}
}

// share is how many sightings each of the bots asked may report, where the core will use
// limit of them in all; 0 where it names no limit. Every bot has the same share: one that
// answers later, in the same session or at another server, does not find the room used up
// by the first, and the same question shows the same packs whichever bot was the faster.
func share(limit, bots int) int {
	if limit <= 0 || bots == 0 {
		return 0
	}
	return max(limit/bots, 1)
}

// room says whether the nth copy of this bot (counted from 1) is within its share.
func (a *ask) room(nth int) bool { return a.most == 0 || nth <= a.most }

// noteShare says in the conversation that a bot showed more than its share.
func (a *ask) noteShare(shown int) {
	if a.most > 0 && shown > a.most {
		a.s.note(fmt.Sprintf("the first %d of the %d packs %s showed are reported: that is this bot's share of what one question shows",
			a.most, shown, clean(a.b.nick, nickLimit)))
	}
}

// askable says whether a file's name can be searched for: it is one line of text, and
// no space at either end would be lost on the way.
func askable(name string) bool {
	return utf8.ValidString(name) && !strings.ContainsAny(name, "\r\n\x00") && strings.TrimSpace(name) == name
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
