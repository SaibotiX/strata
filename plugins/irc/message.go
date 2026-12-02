package irc

// One line of IRC, and the text in it.
//
// A line is "[@tags ][:source ]COMMAND parameters...", the last parameter after " :" being
// free text (RFC 1459 section 2.3.1; message tags are IRCv3's). IRC has no character set
// of its own: a server passes bytes on. What strata shows and reports is UTF-8, so text
// that is no UTF-8 is read as Windows-1252, the other encoding IRC clients write, and
// the codes with which clients colour and style text are taken out.

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// message is one line a server sent.
type message struct {
	source  string   // who it is from: a server's name, or nick!user@host
	command string   // the command in upper case, or the three digits of a numeric
	params  []string // its parameters, the free text last
}

// nick returns the nick of a message's source: what stands before "!".
func (m message) nick() string {
	nick, _, _ := strings.Cut(m.source, "!")
	return nick
}

// param returns the parameter at i, or "" where the message has none there.
func (m message) param(i int) string {
	if i < 0 || i >= len(m.params) {
		return ""
	}
	return m.params[i]
}

// last returns the last parameter: the free text of a message.
func (m message) last() string { return m.param(len(m.params) - 1) }

// numeric returns the number of a numeric reply, and 0 for any other command.
func (m message) numeric() int {
	if len(m.command) != 3 {
		return 0
	}
	n := 0
	for i := 0; i < 3; i++ {
		if m.command[i] < '0' || m.command[i] > '9' {
			return 0
		}
		n = n*10 + int(m.command[i]-'0')
	}
	return n
}

// parse reads one line without its line ending. A line that is empty or has no command
// is no message.
func parse(line string) (message, bool) {
	var m message
	if strings.HasPrefix(line, "@") { // message tags: nothing strata asked for, so nothing it reads
		_, rest, found := strings.Cut(line, " ")
		if !found {
			return m, false
		}
		line = strings.TrimLeft(rest, " ")
	}
	if strings.HasPrefix(line, ":") {
		source, rest, found := strings.Cut(line[1:], " ")
		if !found {
			return m, false
		}
		m.source, line = source, strings.TrimLeft(rest, " ")
	}
	for line != "" {
		if line[0] == ':' {
			m.params = append(m.params, line[1:])
			break
		}
		word, rest, _ := strings.Cut(line, " ")
		m.params = append(m.params, word)
		line = strings.TrimLeft(rest, " ")
	}
	if len(m.params) == 0 || m.params[0] == "" {
		return m, false
	}
	m.command, m.params = strings.ToUpper(m.params[0]), m.params[1:]
	return m, true
}

// windows1252 holds what the bytes 0x80 to 0x9F mean in Windows-1252; the bytes from 0xA0
// on mean the Unicode character of the same number, as in ISO 8859-1.
var windows1252 = [32]rune{
	0x20AC, 0x81, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x8D, 0x017D, 0x8F,
	0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x9D, 0x017E, 0x0178,
}

// utf8Text returns text as UTF-8: as it is where it is UTF-8 already, and read as
// Windows-1252 otherwise.
func utf8Text(text string) string {
	if utf8.ValidString(text) {
		return text
	}
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c < 0x80:
			b.WriteByte(c)
		case c < 0xA0:
			b.WriteRune(windows1252[c-0x80])
		default:
			b.WriteRune(rune(c))
		}
	}
	return b.String()
}

// The codes with which IRC clients style text.
const (
	bold      = '\x02'
	colour    = '\x03'
	hexColour = '\x04'
	reset     = '\x0f'
	monospace = '\x11'
	reverse   = '\x16'
	italics   = '\x1d'
	strike    = '\x1e'
	underline = '\x1f'
)

// plain takes the codes for colour and style out of text: a bot writes its packs' names
// in bold or in colour, and a name is the letters alone. A colour code is followed by up to
// two digits, and by a comma and up to two more for the background; a hex colour by six
// hex digits each.
func plain(text string) string {
	if !strings.ContainsAny(text, "\x02\x03\x04\x0f\x11\x16\x1d\x1e\x1f") {
		return text
	}
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case bold, reset, monospace, reverse, italics, strike, underline:
		case colour:
			i += digits(text[i+1:], 2, isDigit)
			if i+2 < len(text) && text[i+1] == ',' && isDigit(text[i+2]) {
				i += 1 + digits(text[i+2:], 2, isDigit)
			}
		case hexColour:
			if digits(text[i+1:], 6, isHex) == 6 {
				i += 6
				if i+1 < len(text) && text[i+1] == ',' && digits(text[i+2:], 6, isHex) == 6 {
					i += 7
				}
			}
		default:
			b.WriteByte(text[i])
		}
	}
	return b.String()
}

// digits counts how many of the first most bytes of text are digits of a kind.
func digits(text string, most int, is func(byte) bool) int {
	n := 0
	for n < most && n < len(text) && is(text[n]) {
		n++
	}
	return n
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }
func isHex(c byte) bool {
	return isDigit(c) || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

// readable returns what a server or a bot said as text to work with: UTF-8, without
// codes for colour and style.
func readable(text string) string { return plain(utf8Text(text)) }

// clean makes text fit to show: one line of UTF-8 that prints, of bounded length.
func clean(text string, most int) string {
	words := strings.FieldsFunc(strings.ToValidUTF8(text, "�"), func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	})
	runes := []rune(strings.Join(words, " "))
	if len(runes) > most {
		runes = append(runes[:most], '…')
	}
	return string(runes)
}

// fold returns a nick or a channel's name as a server compares it: IRC knows no
// difference between upper and lower case, and under the mapping "rfc1459", which is
// what a server means that names none, the characters {}|^ are the lower case of []\~
// (RFC 1459 section 2.2).
func fold(name string, ascii bool) string {
	b := []byte(name)
	for i, c := range b {
		switch {
		case 'A' <= c && c <= 'Z':
			b[i] = c + 'a' - 'A'
		case ascii:
		case c == '[':
			b[i] = '{'
		case c == ']':
			b[i] = '}'
		case c == '\\':
			b[i] = '|'
		case c == '~':
			b[i] = '^'
		}
	}
	return string(b)
}

// sendable says whether text can be one word of a line strata sends: nothing in it ends
// the line or the word, or begins a line's free text.
func sendable(word string) bool {
	return word != "" && !strings.ContainsAny(word, "\r\n\x00 ,\x07") && word[0] != ':'
}
