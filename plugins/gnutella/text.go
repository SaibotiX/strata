package gnutella

// Text that leaves the plugin: one line of valid UTF-8, cleaned and cut.

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// clean makes one line of text that came from outside: valid UTF-8, nothing a terminal or
// a page would act on, spaces of any kind as one space, cut to at most most runes.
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

// addresses finds what is written as an internet address: four numbers with dots, or
// groups of hexadecimal digits with at least three colons.
var addresses = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b|(?:[0-9A-Fa-f]{0,4}:){3,7}[0-9A-Fa-f]{0,4}`)

// spoken makes one line of what an ultrapeer said in words of its own: its status line,
// the name of its program, its goodbye. An ultrapeer is a stranger's computer that the
// handshake told the asker's address, and its words can name that address or a host it
// sends the asker to. A conversation gets passed on, and neither is part of it: whatever
// is written as an address is shown as "(an address)", before the line is cut, so that no
// half of one is left at its end.
func spoken(text string, most int) string {
	return clean(addresses.ReplaceAllString(clean(text, maxLine), "(an address)"), most)
}

// places finds the one place where a status line names where it takes the asker to be:
// gtk-gnutella refuses an address of a country its keeper limits with "403 Limiting
// connections from <country>". No other line
// of its handshake names the asker's place or address.
var places = regexp.MustCompile(`(?i)\b(connections from)\s+\S.*$`)

// placeless shows the place a status line names for the asker as "(a place)": it is the
// user's own, as their address is, and a conversation gets passed on.
func placeless(reason string) string {
	return places.ReplaceAllString(reason, "$1 (a place)")
}

// cutBytes cuts text to at most most bytes without cutting a character in two.
func cutBytes(text string, most int) string {
	for len(text) > most {
		_, last := utf8.DecodeLastRuneInString(text)
		text = text[:len(text)-last]
	}
	return strings.TrimRight(text, " ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// count writes a number with its noun: "1 host", "3 hosts".
func count(n int, one, many string) string {
	return fmt.Sprintf("%d %s", n, plural(n, one, many))
}
