package directconnect

// NMDC, the protocol of the first Direct Connect of 1999 (NMDC specification): commands
// that begin with $ and end with |, in the character set of the hub's users, and chat
// lines that begin with the speaker's nick in angle brackets.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// nmdcVersion is what a client states as "$Version": the number of the protocol, which is
// the last version of the first client and "what is commonly used by current clients"
// (NMDC specification, 4.4.28). It is no program's number.
const nmdcVersion = "1,0091"

// nmdcSupports are the extensions strata announces, each one true of it (NMDC
// specification, 4.5.9 and 4.6): it needs no "$Hello" for every user who comes (NoHello),
// asks for no user's description (NoGetINFO), and searches by Tiger tree hash (TTHSearch).
const nmdcSupports = "$Supports NoHello NoGetINFO TTHSearch|"

// nmdcKey computes the answer to a hub's "$Lock" (NMDC specification, 4.4.39): each byte
// from its lock byte and the one before, the first from the first and the last two and the
// number 5, every byte with its halves swapped, and the six bytes a command cannot carry
// written as /%DCNnnn%/.
func nmdcKey(lock []byte) []byte {
	n := len(lock)
	if n < 3 {
		return nil
	}
	key := make([]byte, n)
	key[0] = lock[0] ^ lock[n-1] ^ lock[n-2] ^ 5
	for i := 1; i < n; i++ {
		key[i] = lock[i] ^ lock[i-1]
	}
	out := make([]byte, 0, n+20)
	for _, k := range key {
		k = k<<4 | k>>4
		switch k {
		case 0, 5, 36, 96, 124, 126:
			out = fmt.Appendf(out, "/%%DCN%03d%%/", k)
		default:
			out = append(out, k)
		}
	}
	return out
}

// unescapeNMDC reads text a command carried: "&#36;" is a dollar sign, "&#124;" a pipe and
// "&amp;" an ampersand, the spelling NMDC clients give the two characters a command cannot
// hold.
func unescapeNMDC(text string) string {
	if !strings.Contains(text, "&") {
		return text
	}
	return strings.NewReplacer("&#36;", "$", "&#124;", "|", "&amp;", "&").Replace(text)
}

// escapeNMDC is the other way round.
func escapeNMDC(text string) string {
	return strings.NewReplacer("&", "&amp;", "$", "&#36;", "|", "&#124;").Replace(text)
}

// chatLine splits a chat line, "<nick> text", into who spoke and what.
func chatLine(cmd []byte) (nick string, text []byte, ok bool) {
	if len(cmd) == 0 || cmd[0] != '<' {
		return "", nil, false
	}
	end := bytes.Index(cmd, []byte("> "))
	if end < 0 {
		return "", nil, false
	}
	return string(cmd[1:end]), cmd[end+2:], true
}

// nmdcHears takes what a hub says beside the login and the answers: its own words, and its
// refusals. A chat line is the hub's own while strata is not yet let in: before that no
// user's line is passed to it. Afterwards users speak in the same form, so only lines
// under a name the hub itself used before are taken, and every other is passed over
// unread. gave is false for a command this function has no use for.
func (s *session) nmdcHears(cmd []byte) (gave bool, err error) {
	if nick, text, ok := chatLine(cmd); ok {
		if !s.entered || s.voices[nick] {
			s.voices[nick] = true
			s.hears(unescapeNMDC(s.hub.text.decode(text)))
		}
		return true, nil
	}
	name, rest, _ := bytes.Cut(cmd, []byte(" "))
	switch string(name) {
	case "$HubIsFull", "$ValidateDenide", "$BadPass", "$ForceMove":
		// The hub's "no". Hub software says why in a line of chat before or after it, and
		// hangs up: the refusal is made when the hub has said its last word (nmdcRefused).
		if string(name) == "$ForceMove" && s.where == "" {
			s.where = s.hub.fit(s.hub.text.decode(rest), 200)
		}
		if s.verdict == "" {
			s.verdict = string(name)
			if err := s.bound(lastWords); err != nil {
				return true, s.nmdcRefused() // the "no" stands, without what might follow it
			}
		}
		return true, nil
	case "$HubName":
		s.about.name = clean(unescapeNMDC(s.hub.text.decode(rest)), 80)
		return true, nil
	case "$HubTopic":
		s.about.topic = clean(unescapeNMDC(s.hub.text.decode(rest)), 160)
		return true, nil
	case "$NickList":
		// "nick$$nick$$": the nicks are counted and not read.
		s.about.users, s.about.counted = bytes.Count(rest, []byte("$$")), true
		if len(rest) > 0 && !bytes.HasSuffix(rest, []byte("$$")) {
			s.about.users++
		}
		s.listed = true
		return true, nil
	case "$MyINFO":
		// A hub that sends a newcomer no list of nicks sends it the description of every
		// user: those are counted, and not read either.
		if nick, _, _ := bytes.Cut(bytes.TrimPrefix(rest, []byte("$ALL ")), []byte(" ")); !s.listed && s.seen != nil && len(s.seen) < 1<<17 {
			s.seen[string(nick)] = true
			s.about.users, s.about.counted = len(s.seen), true
		}
		return true, nil
	case "$To:":
		// "$To: <nick> From: <nick> $<nick> text": a line for strata alone.
		if _, line, ok := bytes.Cut(rest, []byte(" $")); ok {
			if nick, text, ok := chatLine(line); ok && (!s.entered || s.voices[nick]) {
				s.hears(unescapeNMDC(s.hub.text.decode(text)))
			}
		}
		return true, nil
	}
	return false, nil
}

// nmdcRefused is the hub's "no", made of the command that said it and of the hub's own
// words around it. A hub that is full is left alone for fullRest. A hub that sends strata
// elsewhere is not followed.
func (s *session) nmdcRefused() error {
	at := s.hub.addr
	switch s.verdict {
	case "$HubIsFull":
		s.rest(fullRest)
		return s.refuse("it is full", sdk.Busy(fullRest, "%s is full%s; it is left alone for %s", at, s.quote(), fullRest))
	case "$ValidateDenide":
		return s.refuse("it does not take the nick", fmt.Errorf("%w: %s does not take the nick %q%s: it is taken, or kept for somebody. "+
			"Choose another in the row", sdk.ErrNotReady, at, s.hub.shown(), s.quote()))
	case "$BadPass":
		return s.refuse("it refuses the password", fmt.Errorf("%w: %s refuses the password%s", sdk.ErrAuth, at, s.quote()))
	}
	return s.refuse("it sends strata to another hub", s.moved(s.where, s.quote()))
}

// nmdcLogin takes the session from the hub's "$Lock" to its "$Hello" for strata's nick,
// and then says who strata is.
//
// What strata says of itself is true: the tag names the program and the plugin's version,
// that it cannot be reached (M:P), in how many hubs it is, and that it has no slot to give
// (S:0); it shares 0 bytes. It gives no description, no e-mail address and no speed.
func (s *session) nmdcLogin() error {
	var fits bool
	if s.nick, fits = s.hub.text.encode(s.hub.nick); !fits {
		return fmt.Errorf("%w: the nick has letters the hub's character set cannot write", sdk.ErrNotReady)
	}
	if err := s.bound(loginPatience); err != nil {
		return s.lost(err, "before the login")
	}
	// The hub speaks first: nothing is sent, and nothing shown as sent, before its lock.
	keyed := false
	for {
		cmd, err := s.in.next()
		if err != nil {
			return s.lost(err, "during the login")
		}
		if gave, err := s.nmdcHears(cmd); err != nil {
			return err
		} else if gave {
			continue
		}
		name, rest, _ := bytes.Cut(cmd, []byte(" "))
		switch string(name) {
		case "$Lock":
			if keyed {
				continue
			}
			s.rule = ruleOf(rest)
			lock, pk, _ := bytes.Cut(rest, []byte(" Pk="))
			key := nmdcKey(lock)
			if key == nil {
				return fmt.Errorf("%s greets with a lock strata cannot answer", s.hub.addr)
			}
			if len(pk) > 0 {
				s.about.software = clean(s.hub.text.decode(pk), 80)
			}
			var login []byte
			// "If a client or hub implements an extension, the $Lock command MUST start
			// with 'EXTENDEDPROTOCOL'", and "$Supports" "MUST be sent before $Key".
			if bytes.HasPrefix(lock, []byte("EXTENDEDPROTOCOL")) {
				login = append(login, nmdcSupports...)
			}
			login = append(append(append(login, "$Key "...), key...), '|')
			login = append(append(append(login, "$ValidateNick "...), s.nick...), '|')
			if err := s.send(login); err != nil {
				return s.lost(err, "during the login")
			}
			sdk.Tracef(s.out, "> %s: NMDC; the key to the hub's lock, and log in as %q, as a client that cannot be reached and shares nothing",
				s.hub.addr, s.hub.shown())
			keyed = true
		case "$GetPass":
			if err := s.nmdcPassword(); err != nil {
				return err
			}
		case "$Hello":
			if !keyed || !bytes.Equal(rest, s.nick) {
				continue
			}
			// The tag, as every client writes one: the program, its version, the
			// mode, the hubs as user, as registered user and as operator, the slots.
			tag := fmt.Sprintf("<%s V:%s,M:P,H:%d/0/0,S:0>", program, version, s.beside)
			info := fmt.Appendf(nil, "$Version %s|$GetNickList|$MyINFO $ALL %s %s$ $\x01$$0$|", nmdcVersion, s.nick, tag)
			if err := s.send(info); err != nil {
				return s.lost(err, "during the login")
			}
			s.loggedAt = s.net.host.Now()
			return s.nmdcSettle()
		}
	}
}

// nmdcSettle waits, once the hub said "$Hello", until it shows strata on its list of
// users: it sends a newcomer the description of every user, the newcomer's own among them,
// or the list of nicks. Only then does a hub pass a search on (settleTime).
func (s *session) nmdcSettle() error {
	if err := s.bound(settleTime); err != nil {
		return s.lost(err, "during the login")
	}
	mine := append(append([]byte("$MyINFO $ALL "), s.nick...), ' ')
	for {
		cmd, err := s.in.next()
		switch {
		case err == nil:
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, errTooMuch), errors.Is(err, errTooLong):
			return s.lost(err, "during the login")
		case s.verdict != "":
			return s.nmdcRefused()
		default:
			sdk.Tracef(s.out, "< %s: logged in; it shows no list of its users within %s, and is asked all the same", s.hub.addr, settleTime)
			return nil
		}
		if bytes.HasPrefix(cmd, mine) {
			if !s.listed {
				s.seen[string(s.nick)] = true
				s.about.users, s.about.counted = len(s.seen), true
			}
			sdk.Tracef(s.out, "< %s: logged in, and on its list of users", s.hub.addr)
			return nil
		}
		if _, err := s.nmdcHears(cmd); err != nil {
			return err
		}
	}
}

// nmdcPassword answers a hub that asks for the password of the nick. NMDC sends a password
// as it is typed ("in plain text", NMDC specification, 4.4.7), so strata sends it only on an
// encrypted connection, unless the row allows otherwise.
//
// And encrypted to whom: a password goes under a certificate nobody vouches for only where
// the user said whose it is. A hub known by nothing but the first
// certificate it showed is whoever answered that first connection, and would be handed the
// password. Direct Connect has its own word for "this is the hub's certificate", the
// keyprint in the address: so the password is sent where the address states the
// certificate or the public authorities vouch for it, and otherwise the failure names the
// address to write. The row's switch that lets a password travel unencrypted allows this
// too: it allows more.
func (s *session) nmdcPassword() error {
	sdk.Tracef(s.out, "< %s: it asks for the password of this nick", s.hub.addr)
	switch {
	case s.hub.password == "":
		return fmt.Errorf("%w: %s asks for a password: the nick %q is registered there. Enter its password in the row, or choose another nick",
			sdk.ErrAuth, s.hub.addr, s.hub.shown())
	case !s.hub.secure && !s.hub.plain:
		return fmt.Errorf("%w: %s asks for the password, and this connection is not encrypted: NMDC sends a password as it is typed, "+
			"so strata sends it only to an nmdcs:// address. Where the hub has none, switch on \"Allow password without encryption\" in the row",
			sdk.ErrNotReady, s.hub.addr)
	case s.hub.secure && s.hub.pin == "" && !s.shown.Vouched && !s.hub.plain:
		stated := s.hub.url + "/?kp=SHA256/" + sdk.Name{Scheme: "sha256", Value: s.shown.Fingerprint}.Base32()
		return fmt.Errorf("%w: %s asks for the password, and shows a certificate of its own making (SHA-256 %s), which no public "+
			"authority vouches for: NMDC sends a password as it is typed, so strata sends it only to a hub whose address states its "+
			"certificate. If you know that this certificate is the hub's, write the address in the row as %s",
			sdk.ErrNotReady, s.hub.addr, s.shown.Fingerprint, stated)
	}
	password, _ := s.hub.text.encode(s.hub.password)
	if err := s.send(append(append([]byte("$MyPass "), password...), '|')); err != nil {
		return s.lost(err, "during the login")
	}
	sdk.Tracef(s.out, "> %s: the password", s.hub.addr)
	return nil
}

// nmdcGreeted listens, once logged in, for the list of the hub's nicks, to count it; a hub
// that sends none describes its users one by one, and those are counted until greetTime
// is over. Which of the two comes, and whether before or after strata's own description,
// differs from hub to hub.
func (s *session) nmdcGreeted() {
	if s.listed || s.bound(greetTime) != nil {
		return
	}
	for !s.listed {
		cmd, err := s.in.next()
		if err != nil {
			return // it says no more: the login stands
		}
		if _, err := s.nmdcHears(cmd); err != nil {
			return
		}
	}
}

// nmdcSearch sends the one search, as a client that cannot be reached does: "$Search
// Hub:<nick>", which has the answers come back through the hub. By hash the pattern is
// "F?T?0?9?TTH:<hash>"; by words it is the words with a $ for each space, for any kind of
// file (NMDC specification, 4.4.23).
func (s *session) nmdcSearch(q question) ([]hit, error) {
	line := append(append([]byte("$Search Hub:"), s.nick...), ' ')
	if q.tth != "" {
		line = append(line, "F?T?0?9?TTH:"+q.tth+"|"...)
	} else {
		words := make([]string, len(q.words))
		for i, word := range q.words {
			words[i] = escapeNMDC(word)
		}
		pattern, fits := s.hub.text.encode(strings.Join(words, "$"))
		if !fits {
			return nil, fmt.Errorf("the words have letters the character set of %s (%s) cannot write: it was not asked", s.hub.addr, s.hub.text.name)
		}
		line = append(append(append(line, "F?T?0?1?"...), pattern...), '|')
	}
	if err := s.bound(gatherTime); err != nil {
		return nil, s.lost(err, "before the question")
	}
	if err := s.send(line); err != nil {
		return nil, s.lost(err, "before the question")
	}
	s.asking(q)
	var hits []hit
	dropped, each := 0, map[string]int{}
	for {
		cmd, err := s.in.next()
		if err != nil {
			if s.verdict != "" {
				return nil, s.nmdcRefused()
			}
			return s.gathered(hits, dropped, err)
		}
		if !bytes.HasPrefix(cmd, []byte("$SR ")) {
			if _, err := s.nmdcHears(cmd); err != nil {
				return nil, err
			}
			continue
		}
		h, ok := s.nmdcResult(cmd, q)
		switch {
		case !ok:
		case each[h.user] >= perUser || len(hits) >= maxHits:
			dropped++
		default:
			each[h.user]++
			hits = append(hits, h)
			s.answered()
		}
	}
}

// nmdcResult reads one answer as a hub passes it to a client that cannot be reached:
//
//	$SR <nick> <path><05><size> <free>/<all slots><05>TTH:<hash> (<hub's address>)
//
// with the byte 5 between its parts. An answer about a folder has no size and no hash and
// is none; nor is one without a hash, as programs older than Tiger tree hashes send. To a
// question by hash only an answer with that hash is one. The path is the user's own, with
// backslashes: only the file's name is taken from it.
func (s *session) nmdcResult(cmd []byte, q question) (hit, bool) {
	nick, rest, _ := bytes.Cut(cmd[len("$SR "):], []byte(" "))
	parts := bytes.Split(rest, []byte{5})
	if len(nick) == 0 || len(parts) < 3 {
		return hit{}, false
	}
	stated, _, _ := bytes.Cut(parts[1], []byte(" "))
	size, err := strconv.ParseInt(string(stated), 10, 64)
	named, _, _ := bytes.Cut(parts[2], []byte(" "))
	tth, hashed := strings.CutPrefix(string(named), "TTH:")
	if tth, hashed = readTTH(tth); !hashed || err != nil || size < 0 || (q.tth != "" && tth != q.tth) {
		return hit{}, false
	}
	path := unescapeNMDC(s.hub.text.decode(parts[0]))
	name := path[strings.LastIndexAny(path, `\/`)+1:]
	if name == "" {
		return hit{}, false
	}
	return hit{user: string(nick), tth: tth, size: size, name: name}, true
}
