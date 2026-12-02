package directconnect

// ADC, the newer of the two protocols (ADC specification; ADC extensions): messages of
// text in UTF-8, each ended by a line feed, each beginning with a letter that says how the
// hub passes it on and three that say what it is.

import (
	"cmp"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
	"github.com/SaibotiX/strata/sdk/tiger"
)

// adcToken marks the one search of a session: a client that answers "must copy this field
// to each search result" (ADC specification, 5.3.6). One search, so one fixed word.
const adcToken = "strata"

// adcMsg is one ADC message, read.
type adcMsg struct {
	kind     byte   // how it is passed on: I from the hub itself, B to all, D and E to one, F to some
	cmd      string // what it is: SUP, SID, INF, ...
	from, to string // the session ids of sender and receiver, where the kind has them
	params   []string
}

// parseADC reads one message. ok is false for whatever is none: "Clients must ignore
// unknown/badly formatted messages" (ADC specification, 3.1).
func parseADC(line []byte) (m adcMsg, ok bool) {
	fields := strings.Split(string(line), " ")
	head := fields[0]
	if len(head) != 4 {
		return m, false
	}
	for i := 0; i < 4; i++ {
		if c := head[i]; (c < 'A' || c > 'Z') && (i == 0 || c < '0' || c > '9') {
			return m, false
		}
	}
	m.kind, m.cmd = head[0], head[1:]
	fields = fields[1:]
	take := func() string {
		if len(fields) == 0 {
			ok = false
			return ""
		}
		first := fields[0]
		fields = fields[1:]
		return first
	}
	ok = true
	switch m.kind {
	case 'B':
		m.from = take()
	case 'D', 'E':
		m.from, m.to = take(), take()
	case 'F':
		m.from = take()
		take() // the features it is for
	case 'I', 'H':
	default:
		return m, false // C and U are between clients: no hub sends them
	}
	if !ok {
		return m, false
	}
	m.params = make([]string, 0, len(fields))
	for _, field := range fields {
		text, fine := unescapeADC(field)
		if !fine {
			return m, false // "any message containing unknown escapes must be discarded"
		}
		m.params = append(m.params, text)
	}
	return m, true
}

// named returns the value of the first field that begins with the two letters of name.
func (m adcMsg) named(name string) (string, bool) {
	for _, p := range m.params {
		if strings.HasPrefix(p, name) {
			return p[len(name):], true
		}
	}
	return "", false
}

// flag is named for the fields behind the positional ones, which a STA and a QUI begin with.
func (m adcMsg) flag(skip int, name string) (string, bool) {
	if len(m.params) < skip {
		return "", false
	}
	return adcMsg{params: m.params[skip:]}.named(name)
}

// escapeADC writes text as one field of a message.
func escapeADC(text string) string {
	return strings.NewReplacer(`\`, `\\`, " ", `\s`, "\n", `\n`).Replace(text)
}

// unescapeADC reads a field. `The string "\s" escapes space, "\n" newline and "\\"
// backslash`; every other escape is reserved.
func unescapeADC(field string) (string, bool) {
	if !strings.Contains(field, `\`) {
		return field, true
	}
	var text strings.Builder
	for i := 0; i < len(field); i++ {
		if field[i] != '\\' {
			text.WriteByte(field[i])
			continue
		}
		if i++; i == len(field) {
			return "", false
		}
		switch field[i] {
		case 's':
			text.WriteByte(' ')
		case 'n':
			text.WriteByte('\n')
		case '\\':
			text.WriteByte('\\')
		default:
			return "", false
		}
	}
	return text.String(), true
}

// adcSend writes one message.
func (s *session) adcSend(line string) error { return s.send([]byte(line + "\n")) }

// adcNext reads the next message that is one, passing over what is none. An NMDC hub
// speaks first, and its first byte is a dollar sign, which begins no ADC message.
func (s *session) adcNext() (adcMsg, error) {
	for {
		if first, err := s.in.r.Peek(1); err == nil && first[0] == '$' {
			return adcMsg{}, errNMDC
		}
		line, err := s.in.next()
		if err != nil {
			return adcMsg{}, err
		}
		if m, ok := parseADC(line); ok {
			return m, nil
		}
	}
}

// errNMDC: the hub at an adc address greets as an NMDC hub does.
var errNMDC = errors.New("the greeting of an NMDC hub")

// adcLogin takes the session from the first message to the moment the hub has let strata
// in: the hub sends the newcomer's own description back to it last (ADC specification, 5.1.1,
// NORMAL).
//
// What strata says of itself is true, and no more than a hub needs: the two ids, the nick,
// the program's name and the plugin's version, that it shares no file and no byte and has
// no slot to give, and in how many hubs it is. It names no address and no port: it listens
// nowhere, which is what makes it a passive client, and a hub knows the address it was
// connected from.
func (s *session) adcLogin(me identity) error {
	if err := s.bound(loginPatience); err != nil {
		return s.lost(err, "before the login")
	}
	// BASE is the protocol, TIGR the hash ids and passwords are made with: the one hash
	// the protocol's own example logs in with (ADC specification, 6.1). A line is shown as sent
	// once it was sent, here and everywhere.
	if err := s.adcSend("HSUP ADBASE ADTIGR"); err != nil {
		return s.lost(err, "before the login")
	}
	sdk.Tracef(s.out, "> %s: ADC, with the Tiger hash", s.hub.addr)
	hashes, sent := false, false
	for {
		m, err := s.adcNext()
		if err != nil {
			if errors.Is(err, errNMDC) {
				sdk.Tracef(s.out, "< %s: the greeting of an NMDC hub", s.hub.addr)
				return fmt.Errorf("%w: %s greets as an NMDC hub does: write its address with dchub://, or nmdcs:// if it encrypts",
					sdk.ErrNotReady, s.hub.addr)
			}
			return s.lost(err, "during the login")
		}
		switch m.cmd {
		case "SUP":
			for _, p := range m.params {
				hashes = hashes || p == "ADTIGR"
			}
		case "SID":
			if len(m.params) == 0 || len(m.params[0]) != 4 || sent {
				continue
			}
			if !hashes {
				sdk.Tracef(s.out, "< %s: it does not offer the Tiger hash", s.hub.addr)
				return fmt.Errorf("%s does not offer the Tiger hash (TIGR), the one strata can log in with", s.hub.addr)
			}
			s.sid, sent = m.params[0], true
			inf := "BINF " + s.sid + " ID" + me.cid + " PD" + me.pid + " NI" + escapeADC(s.hub.nick) +
				" AP" + program + " VE" + version + " SS0 SF0 SL0 FS0 HN" + strconv.Itoa(s.beside) + " HR0 HO0"
			if err := s.adcSend(inf); err != nil {
				return s.lost(err, "during the login")
			}
			sdk.Tracef(s.out, "> %s: log in as %q, as a client that cannot be reached and shares nothing", s.hub.addr, s.hub.shown())
		case "INF":
			switch {
			case m.kind == 'I':
				s.adcHub(m)
			case m.from == s.sid && sent:
				s.about.users, s.about.counted = s.about.users+1, true
				sdk.Tracef(s.out, "< %s: logged in", s.hub.addr)
				return nil
			case m.kind == 'B':
				s.about.users, s.about.counted = s.about.users+1, true
				// A bot of the hub's says so of itself ("CT", 1 a bot, 32 the hub): what
				// such a one writes to strata alone are the hub's words.
				if ct, _ := m.named("CT"); len(s.bots) < 32 {
					if kind, err := strconv.Atoi(ct); err == nil && kind&(1|32) != 0 {
						s.bots[m.from] = true
					}
				}
			}
		case "GPA":
			if err := s.adcPassword(m); err != nil {
				return err
			}
		default:
			if err := s.adcHears(m); err != nil {
				return err
			}
		}
	}
}

// adcHub notes what a hub says of itself: "the NI becomes hub name, the VE the hub
// version, and DE the hub description" (ADC specification, 5.3.4).
func (s *session) adcHub(m adcMsg) {
	if v, ok := m.named("NI"); ok {
		s.about.name = clean(v, 80)
	}
	if v, ok := m.named("DE"); ok {
		s.about.topic = clean(v, 160)
	}
	software, _ := m.named("AP")
	if v, ok := m.named("VE"); ok {
		software = strings.TrimSpace(software + " " + v)
	}
	if software != "" {
		s.about.software = clean(software, 80)
	}
}

// adcPassword answers a hub that asks for the password of the nick: with "the password
// (utf-8 encoded bytes), followed by the random data (binary), passed through the session
// hash algorithm" (ADC specification, 5.3.11). The password itself is never sent, so the
// answer may travel on a connection that is not encrypted.
func (s *session) adcPassword(m adcMsg) error {
	if s.hub.password == "" {
		sdk.Tracef(s.out, "< %s: it asks for the password of this nick", s.hub.addr)
		return fmt.Errorf("%w: %s asks for a password: the nick %q is registered there. Enter its password in the row, or choose another nick",
			sdk.ErrAuth, s.hub.addr, s.hub.shown())
	}
	var salt []byte
	if len(m.params) > 0 {
		salt, _ = b32.DecodeString(m.params[0])
	}
	if len(salt) == 0 {
		return fmt.Errorf("%s asks for the password with a question strata cannot read", s.hub.addr)
	}
	hash := tiger.New()
	hash.Write([]byte(s.hub.password))
	hash.Write(salt)
	sdk.Tracef(s.out, "< %s: it asks for the password", s.hub.addr)
	if err := s.adcSend("HPAS " + b32.EncodeToString(hash.Sum(nil))); err != nil {
		return s.lost(err, "during the login")
	}
	sdk.Tracef(s.out, "> %s: the password, hashed with what the hub sent", s.hub.addr)
	return nil
}

// adcHears takes what a hub says beside the login and the answers: its own words, a
// status, and that strata is to go. The hub's own words are what it says itself (the kind
// I) and what one of its bots writes to strata alone; whatever users say is passed over
// unread.
func (s *session) adcHears(m adcMsg) error {
	switch {
	case m.cmd == "MSG" && len(m.params) > 0 && (m.kind == 'I' || (m.to == s.sid && s.sid != "" && s.bots[m.from])):
		s.hears(m.params[0])
	case m.cmd == "STA" && m.kind == 'I' && len(m.params) > 0:
		s.adcStatus(m)
	case m.cmd == "QUI" && len(m.params) > 0 && m.params[0] == s.sid && s.sid != "":
		return s.adcRefused(&m)
	}
	return nil
}

// adcStatus reads a status of the hub: "xyy", x the severity, yy the code (ADC specification,
// 5.3.1). Severity 1 is a complaint the hub goes on after: its words are kept for what
// follows. Severity 2 is fatal: the hub ends the session, and hub software says so in two
// messages, the status with the reason and then "QUI" with the time to stay away or the
// address to go to. So a fatal status is kept until that word comes or the hub hangs up
// (adcRefused).
func (s *session) adcStatus(m adcMsg) {
	code := m.params[0]
	if len(code) != 3 || code[0] == '0' {
		return // a confirmation
	}
	if code[0] == '2' && s.fatal == nil {
		s.fatal = &m
		return
	}
	if len(m.params) > 1 {
		s.hears(m.params[1])
	}
}

// adcRefused is the hub's "no", made of what it said: a fatal status, if one came, and its
// word that the session is over (qui), if that came. "It should take action according to
// the reason (i.e. redirect or not reconnect in case of ban)" (ADC specification, 5.3.12).
//
// The time a hub names is "TL", "Time Left until reconnect is allowed, in seconds. -1 =
// forever", in either message. Where the reason is the login itself (the nick, the
// password, a field), hub software writes TL-1 for "do not come back like this": the user
// mends the row, and nothing is kept. Otherwise the hub is left alone for the time it
// named, and for a ban without an end a day: by then it is asked once, and says so again
// if it still means it. A "never" without a ban is no ban: a hub says it to a client it
// wants changed, and nothing is kept of it.
func (s *session) adcRefused(qui *adcMsg) error {
	at, code, words, seconds, where := s.hub.addr, "", "", "", ""
	var status adcMsg
	if s.fatal != nil {
		status = *s.fatal
		code = status.params[0][1:]
		if len(status.params) > 1 {
			words = s.hub.words(status.params[1])
		}
		seconds, _ = status.flag(2, "TL")
	}
	if qui != nil {
		if v, ok := qui.flag(1, "MS"); ok && words == "" {
			words = s.hub.words(v)
		}
		if v, ok := qui.flag(1, "TL"); ok {
			seconds = v
		}
		if v, ok := qui.flag(1, "RD"); ok {
			where = s.hub.fit(v, 200)
		}
	}
	says := s.quote()
	if words != "" {
		says = "; it says " + strconv.Quote(words)
	}
	wait, forGood := time.Duration(0), false
	if n, err := strconv.ParseInt(seconds, 10, 64); err == nil && n > 0 {
		wait = time.Duration(min(n, int64(sdk.QuietLimit/time.Second))) * time.Second
	} else if err == nil && n < 0 {
		forGood = true
	}
	switch code {
	case "11":
		wait = cmp.Or(wait, fullRest)
		s.rest(wait)
		return s.refuse("it is full", sdk.Busy(wait, "%s is full%s; it is left alone for %s", at, says, wait))
	case "21":
		return s.refuse("it does not take the nick", fmt.Errorf("%w: %s does not take the nick %q%s: choose another in the row",
			sdk.ErrNotReady, at, s.hub.shown(), says))
	case "22":
		return s.refuse("the nick is taken", fmt.Errorf("%w: at %s the nick %q is taken%s: choose another in the row",
			sdk.ErrNotReady, at, s.hub.shown(), says))
	case "23":
		return s.refuse("it refuses the password", fmt.Errorf("%w: %s refuses the password%s", sdk.ErrAuth, at, says))
	case "24":
		return s.refuse("strata's id is in use there", fmt.Errorf("%s says the id strata is known by is in use there%s: "+
			"another strata of yours is asking there at this moment, or another row leads to the same hub", at, says))
	case "26":
		return s.refuse("it takes registered users only", fmt.Errorf("%w: %s lets in only whom it knows%s: register the nick with the hub's keeper "+
			"and enter its password in the row", sdk.ErrAuth, at, says))
	case "27":
		return s.refuse("it does not take strata's id", fmt.Errorf("%s does not take the id strata is known by%s", at, says))
	case "43":
		field := ""
		if v, ok := status.flag(2, "FM"); ok {
			field = fmt.Sprintf(": it wants the field %q of a client, which strata does not send", clean(v, 8))
		} else if v, ok := status.flag(2, "FB"); ok {
			field = fmt.Sprintf(": it does not take what strata says of itself in the field %q", clean(v, 8))
		}
		return s.refuse("it wants more of a client than strata is", fmt.Errorf("%s turned strata away%s%s", at, field, says))
	case "45":
		feature, _ := status.flag(2, "FC")
		return s.refuse("it wants a feature strata does not have", fmt.Errorf("%s turned strata away: it wants the feature %q of a client, which strata does not have%s",
			at, clean(feature, 8), says))
	}
	switch {
	case where != "":
		return s.refuse("it sends strata to another hub", s.moved(where, says))
	case wait > 0:
		s.rest(wait)
		return s.refuse("it wants strata gone for a time", sdk.Busy(wait, "%s turned strata away for %s%s; it is left alone that long", at, wait, says))
	case code == "31", forGood && (code == "30" || code == "32"):
		s.rest(sdk.QuietLimit)
		return s.refuse("it wants strata gone for good", sdk.Busy(sdk.QuietLimit,
			"%s turned strata away for good%s; it is left alone, and asked once more in a day at the earliest", at, says))
	case forGood:
		// "Do not come back", without a ban: what a hub says to a client it wants changed
		// (Luadch hubs say it to a client without a free slot). Nothing is kept.
		return s.refuse("it turns strata away, and wants it back only otherwise", fmt.Errorf("%s turned strata away%s, "+
			"and tells such a client not to come back as it is", at, says))
	case code != "":
		return s.refuse("it turns strata away, with the status "+clean(code, 2), fmt.Errorf("%s turned strata away (status %s)%s", at, clean(code, 2), says))
	}
	return s.refuse("it ends the session", fmt.Errorf("%s ended the session%s", at, says))
}

// moved is the failure of a hub that sends strata to another address. It names the
// address for the user to enter, and follows nobody.
func (s *session) moved(where, says string) error {
	return fmt.Errorf("%w: %s sends its users on to %s%s. strata follows no hub to another: "+
		"if you trust that address, enter it in the row", sdk.ErrNotReady, s.hub.addr, strconv.Quote(where), says)
}

// adcSearch sends the one search to all users of the hub and gathers their answers, which
// come through the hub because strata cannot be reached any other way.
func (s *session) adcSearch(q question) ([]hit, error) {
	line := "BSCH " + s.sid
	if q.tth != "" {
		line += " TR" + q.tth
	} else {
		for _, word := range q.words {
			line += " AN" + escapeADC(word)
		}
		line += " TY1" // files, no folders
	}
	line += " TO" + adcToken
	if err := s.bound(gatherTime); err != nil {
		return nil, s.lost(err, "before the question")
	}
	if err := s.adcSend(line); err != nil {
		return nil, s.lost(err, "before the question")
	}
	s.asking(q)
	var hits []hit
	dropped, each := 0, map[string]int{}
	for {
		m, err := s.adcNext()
		if err != nil {
			if s.fatal != nil {
				return nil, s.adcRefused(nil)
			}
			return s.gathered(hits, dropped, err)
		}
		if m.cmd != "RES" {
			if err := s.adcHears(m); err != nil {
				return nil, err
			}
			if m.cmd == "STA" && m.kind == 'I' && s.fatal == nil && len(m.params) > 0 && len(m.params[0]) == 3 && m.params[0][0] == '1' {
				// The hub complains and goes on, and nothing but the search was said to it.
				sdk.Tracef(s.out, "< %s: it does not take the question", s.hub.addr)
				return nil, fmt.Errorf("%s did not take the question%s", s.hub.addr, s.quote())
			}
			continue
		}
		h, ok := adcResult(m, s.sid, q)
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

// adcResult reads one answer: "RES", sent to strata's session alone, with the file's path
// in the user's share (FN), its size (SI) and its Tiger tree hash (TR). An answer for
// another session or another search, one without a hash or a size, and one about a folder
// are none. To a question by hash only an answer with that hash is one.
func adcResult(m adcMsg, sid string, q question) (hit, bool) {
	if m.kind != 'D' || m.to != sid || m.from == "" {
		return hit{}, false
	}
	if token, has := m.named("TO"); has && token != adcToken {
		return hit{}, false
	}
	stated, _ := m.named("TR")
	tth, hashed := readTTH(stated)
	path, _ := m.named("FN")
	bytes, _ := m.named("SI")
	size, err := strconv.ParseInt(bytes, 10, 64)
	if !hashed || err != nil || size < 0 || path == "" || strings.HasSuffix(path, "/") || (q.tth != "" && tth != q.tth) {
		return hit{}, false
	}
	return hit{user: m.from, tth: tth, size: size, name: path[strings.LastIndex(path, "/")+1:]}, true
}
