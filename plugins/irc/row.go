package irc

// Rows, and the identity of a copy.
//
// A row is a bot: the server it is on, its nick, and how strata comes in there. Rows that
// come in the same way at the same server share one session (login); a row that differs in
// anything of that gets a session of its own.

import (
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// The ports IRC lives on by custom: 6667 in plain, 6697 encrypted (RFC 7194).
const (
	plainPort  = 6667
	securePort = 6697
)

// login is how strata comes in at one server: everything rows must agree in to share a
// session. It is comparable: a map is keyed by it.
type login struct {
	host     string // in lower case; an IPv6 address without brackets
	port     int
	secure   bool   // the connection is encrypted from its first byte
	ownCert  bool   // the server's certificate is its own: trust on first use
	nick     string // the nick strata takes
	account  string // the account to log in to; "" for none
	password string
	plain    bool // the login may travel unencrypted
}

// addr is what is dialled, and what a server's wish for quiet and its certificate are kept
// under: host and port, in lower case.
func (l login) addr() string {
	host := l.host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + strconv.Itoa(l.port)
}

// name is what people read for the server in traces and errors: its host, and the port
// where that is not the one custom has for the kind of connection.
func (l login) name() string {
	if (l.secure && l.port == securePort) || (!l.secure && l.port == plainPort) {
		return l.host
	}
	return l.addr()
}

// mask hides the password and the account's name in text that is shown: the name is how a
// network knows its user, and a trace gets passed on. The longer one goes first: it may
// hold the other.
func (l login) mask(text string) string {
	first, second := l.password, l.account
	if len(second) > len(first) {
		first, second = second, first
	}
	for _, hidden := range []string{first, second} {
		if hidden != "" {
			text = strings.ReplaceAll(text, hidden, "***")
		}
	}
	return text
}

// fit makes text fit to show to whoever asked with this login: masked, then cleaned and
// cut. Cut first, half a secret would stay at the line's end.
func (l login) fit(text string, most int) string { return clean(l.mask(text), most) }

// bot is a row whose fields were accepted.
type bot struct {
	row     sdk.Source
	login   login
	nick    string // the bot's nick, as the user wrote it
	channel string // the channel to join first; "" for none
}

// The limits of what a row may hold. A nick is 9 characters in RFC 1459 and up to some 30
// on today's servers; a channel's name is 50 in RFC 1459 and up to 64 on today's servers.
const (
	nickLimit    = 64
	channelLimit = 128
)

// readBot reads a row. An error says in words what the user must change.
func readBot(row sdk.Source) (bot, error) {
	v := func(key string) string { return strings.TrimSpace(row.Values[key]) }
	b := bot{row: row, nick: v(botField), channel: v(channelField)}
	l := login{secure: v(secureField) != "false", ownCert: v(ownCertField) == "true", nick: v(nickField),
		account: v(accountField), password: row.Values[passwordField], plain: v(plainField) == "true"}
	host, port, err := readServer(v(serverField), l.secure)
	if err != nil {
		return bot{}, err
	}
	l.host, l.port = host, port
	switch {
	case !isNick(b.nick):
		return bot{}, errors.New("the bot's nick is missing or is none: it is one word, like XDCC|Bot01")
	case !isNick(l.nick):
		return bot{}, errors.New("the nick strata is to take is missing or is none: it is one word of letters and digits, like reader42")
	case b.channel != "" && !isChannel(b.channel):
		return bot{}, errors.New("the channel is no channel's name: it is one word that begins with #, like #files")
	case l.account != "" && (!sendable(l.account) || len(l.account) > 200):
		return bot{}, errors.New("the account's name cannot be sent: it is one word")
	case strings.ContainsAny(l.password, "\r\n\x00") || len(l.password) > 300:
		return bot{}, errors.New("the password cannot be sent: it holds a line break or is too long")
	case l.account == "" && l.password != "":
		return bot{}, errors.New("the row has a password and no account: strata logs in to an account by its name and its password")
	case l.account != "" && l.password == "":
		return bot{}, errors.New("the row names an account and has no password for it")
	case l.account != "" && !l.secure && !l.plain:
		return bot{}, errors.New("strata sends a password only over an encrypted connection, and this row's is not; " +
			"switch on \"Encrypted connection\", or, if the server offers none and you accept that the password can be " +
			"read on the way, \"Allow login without encryption\"")
	}
	b.login = l
	return b, nil
}

// readServer reads the address of a server: a host, or host:port. Without a port it is the
// one custom has for the kind of connection.
func readServer(typed string, secure bool) (host string, port int, err error) {
	const how = "type the server's address as a host, or as host:port, like irc.example.net:6697"
	port = plainPort
	if secure {
		port = securePort
	}
	switch {
	case typed == "":
		return "", 0, errors.New("the row names no server")
	case len(typed) > 300 || strings.ContainsAny(typed, "/@ \t"):
		return "", 0, errors.New("the server's address is none strata can ask; " + how)
	}
	host, number, numbered := typed, "", false
	switch {
	case strings.HasPrefix(typed, "["): // an IPv6 address stands in brackets before its port
		end := strings.Index(typed, "]")
		if end < 0 || (typed[end+1:] != "" && typed[end+1] != ':') {
			return "", 0, errors.New("the server's address has a bracket that is not closed, or something behind it that is no port; " + how)
		}
		host = typed[1:end]
		if typed[end+1:] != "" {
			number, numbered = typed[end+2:], true
		}
	case strings.Count(typed, ":") == 1:
		host, number, numbered = strings.Cut(typed, ":")
	}
	if numbered {
		n, convErr := strconv.Atoi(number)
		if convErr != nil || n < 1 || n > 65535 || strings.TrimLeft(number, "0123456789") != "" {
			return "", 0, errors.New("the port in the server's address is not a number from 1 to 65535; " + how)
		}
		port = n
	}
	host = strings.ToLower(host)
	if !isHostName(host) {
		return "", 0, errors.New("the server's address has no host name strata can ask; " + how)
	}
	return host, port, nil
}

// isHostName reports whether text can be the name or address of a host, in lower case.
// Names are ASCII: strata keeps a name the user typed in other letters in its xn-- form.
func isHostName(text string) bool {
	if text == "" || len(text) > 253 {
		return false
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && !strings.ContainsRune("-._:", rune(c)) {
			return false
		}
	}
	return true
}

// isNick reports whether text can be sent as a nick: one word that holds nothing a line
// or a list of targets is cut at, and does not begin like a channel or a status prefix.
func isNick(text string) bool {
	return sendable(text) && len(text) <= nickLimit && !strings.ContainsAny(text, "!@*?.") &&
		!strings.ContainsRune("#&+!~%@$", rune(text[0]))
}

// isChannel reports whether text can be sent as the name of a channel.
func isChannel(text string) bool {
	return sendable(text) && len(text) > 1 && len(text) <= channelLimit && (text[0] == '#' || text[0] == '&')
}

// The identity of a copy. IRC has addresses for a server, a channel and a nick
// ("irc://host:port/nick,isnick", after the draft that never became a standard; "ircs"
// where the connection is encrypted) and none for a pack, so the locator is minted:
//
//	irc://<host>:<port>/<bot>,isnick?xdcc=<name>[&size=<bytes>]
//	ircs://<host>:<port>/<bot>,isnick?xdcc=<name>[&size=<bytes>]
//
// It names the server as the row reaches it (the scheme by the row's encryption, the host
// in lower case, the port always written), the bot (its nick in lower case) and the file:
// its name, and its size once the bot stated one, which is what tells two packs of one
// name apart. The pack's number is no part of it: numbers shift when a bot's list changes,
// so the number goes into the memo. Neither the nick strata took nor anything of a login
// is in it. An IRC client that is handed such an address connects as the row does, opens
// a conversation with the bot, and ignores what follows the "?": strata's pages open
// both schemes, and an "irc" address to a port that wants encryption would open nothing.

// prefix is how the locator of every copy at this bot begins.
func (b bot) prefix() string {
	scheme := "irc"
	if b.login.secure {
		scheme = "ircs"
	}
	return scheme + "://" + b.login.addr() + "/" + escape(fold(b.nick, true)) + ",isnick?xdcc="
}

// locator is the identity of a pack of a name at this bot; size is 0 where the bot stated
// none.
func (b bot) locator(name string, size int64) string {
	l := b.prefix() + escape(name)
	if size > 0 {
		l += "&size=" + strconv.FormatInt(size, 10)
	}
	return l
}

// packOf reads a locator this bot's row wrote: the name and the size it names. here is
// false for anything else: a copy of another bot or server (the row has another address
// since), or a spelling this plugin does not write.
func (b bot) packOf(locator string) (name string, size int64, here bool) {
	rest, ok := strings.CutPrefix(locator, b.prefix())
	if !ok {
		return "", 0, false
	}
	escaped, sizeText, sized := strings.Cut(rest, "&size=")
	name, err := url.PathUnescape(escaped)
	if err != nil || name == "" {
		return "", 0, false
	}
	if sized {
		if size, err = strconv.ParseInt(sizeText, 10, 64); err != nil || size < 1 {
			return "", 0, false
		}
	}
	if b.locator(name, size) != locator {
		return "", 0, false
	}
	return name, size, true
}

// escape writes text into a locator: letters, digits and "-._~" as they are, every other
// byte as %XX.
func escape(text string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		c := text[i]
		if ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || isDigit(c) || strings.IndexByte("-._~", c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

// A memo holds the number a pack had when it was last seen: "#12". It is where a re-check
// begins, and proves nothing: numbers shift.
func memo(number int) string { return "#" + strconv.Itoa(number) }

// readMemo returns the number in a memo, and 0 for anything this plugin does not write: a
// memo comes back through the interface.
func readMemo(text string) int {
	digits, ok := strings.CutPrefix(text, "#")
	if !ok || len(digits) > 6 {
		return 0
	}
	n, err := strconv.Atoi(digits)
	if err != nil || n < 1 || memo(n) != text {
		return 0
	}
	return n
}

// holder is who holds a copy, for people: the bot, and the server it is on.
func (b bot) holder() string { return clean(b.nick, nickLimit) + " on " + b.login.name() }

// who is the name a bot's wish for quiet is kept under: the server and the bot's nick. The
// nick strata took is no part of it: a bot ignores an address, whatever it calls itself.
func (b bot) who() string { return b.login.addr() + " " + fold(b.nick, true) }
