package usenet

// Text as Usenet delivers it: header fields in any character set, with or without the
// wrapping of RFC 2047, and dates in the formats of forty years. Everything that leaves
// this file is UTF-8.

import (
	"errors"
	"io"
	"mime"
	"strings"
	"time"
	"unicode/utf8"
)

// cp1252 holds the characters of Windows-1252 from 0x80 to 0x9F, where it differs from
// Latin-1. Five positions are not assigned.
var cp1252 = [32]rune{
	0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0xFFFD, 0x017D, 0xFFFD,
	0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
}

func fromLatin1(c byte) rune { return rune(c) }

func fromCP1252(c byte) rune {
	if 0x80 <= c && c < 0xA0 {
		return cp1252[c-0x80]
	}
	return rune(c)
}

func fromLatin9(c byte) rune {
	switch c {
	case 0xA4:
		return '€'
	case 0xA6:
		return 'Š'
	case 0xA8:
		return 'š'
	case 0xB4:
		return 'Ž'
	case 0xB8:
		return 'ž'
	case 0xBC:
		return 'Œ'
	case 0xBD:
		return 'œ'
	case 0xBE:
		return 'Ÿ'
	}
	return rune(c)
}

// charsets are the single-byte character sets strata reads besides UTF-8 and ASCII.
var charsets = map[string]func(byte) rune{
	"iso-8859-1": fromLatin1, "iso8859-1": fromLatin1, "latin1": fromLatin1, "l1": fromLatin1,
	"windows-1252": fromCP1252, "cp1252": fromCP1252,
	"iso-8859-15": fromLatin9, "iso8859-15": fromLatin9, "latin9": fromLatin9,
}

func singleByte(raw []byte, char func(byte) rune) string {
	var b strings.Builder
	b.Grow(len(raw) + len(raw)/4)
	for _, c := range raw {
		b.WriteRune(char(c))
	}
	return b.String()
}

// decodeText turns bytes of an unknown character set into UTF-8. Valid UTF-8 is kept;
// anything else is read as Windows-1252, the commonest old set on Usenet, in which every
// byte is some character.
func decodeText(raw []byte) string {
	if utf8.Valid(raw) {
		return string(raw)
	}
	return singleByte(raw, fromCP1252)
}

// words undoes the encoded words of RFC 2047, as in "=?iso-8859-1?Q?caf=E9?=".
var words = mime.WordDecoder{CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
	char := charsets[strings.ToLower(charset)]
	if char == nil {
		return nil, errors.New("a character set strata does not read")
	}
	raw, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}
	return strings.NewReader(singleByte(raw, char)), nil
}}

// headerText makes the content of a header field readable: UTF-8, encoded words undone,
// on one line. A word in a character set strata does not read stays as it was written.
func headerText(raw []byte) string {
	text := decodeText(raw)
	if strings.Contains(text, "=?") {
		if decoded, err := words.DecodeHeader(text); err == nil {
			text = decoded
		}
	}
	return tidy(text)
}

// tidy puts text on one line without control characters.
func tidy(text string) string {
	text = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7F {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(text, "�"))
	return strings.TrimSpace(text)
}

// shorten cuts text to at most max characters.
func shorten(text string, max int) string {
	if utf8.RuneCountInString(text) <= max {
		return text
	}
	return string([]rune(text)[:max]) + "…"
}

// dateLayouts are the forms of an article's Date field without its time zone: RFC 5322
// section 3.3 and the obsolete forms RFC 5536 section 3.1.1 tells readers to accept.
var dateLayouts = func() []string {
	var layouts []string
	for _, clock := range []string{"15:04:05", "15:04"} {
		for _, year := range []string{"2006", "06"} {
			for _, day := range []string{"Mon, 2 Jan ", "2 Jan "} {
				layouts = append(layouts, day+year+" "+clock)
			}
		}
	}
	return layouts
}()

// zoneHours are the time zone names of RFC 5322 section 4.3, in hours east of Greenwich.
// Any other name counts as "-0000", as that section asks.
var zoneHours = map[string]int{"EST": -5, "EDT": -4, "CST": -6, "CDT": -5, "MST": -7, "MDT": -6, "PST": -8, "PDT": -7}

// parseDate reads the date of an article or of an indexer's item. A zone name is looked
// up here and not by the time package, which would read it as this computer's own zone.
func parseDate(text string) (time.Time, bool) {
	if comment := strings.IndexByte(text, '('); comment >= 0 { // as in "+0000 (UTC)"
		text = text[:comment]
	}
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return time.Time{}, false
	}
	zone, hours := "", 0
	switch last := fields[len(fields)-1]; {
	case last[0] == '+' || last[0] == '-':
		zone = " -0700"
	case 'A' <= last[0] && last[0] <= 'Z', 'a' <= last[0] && last[0] <= 'z':
		hours = zoneHours[strings.ToUpper(last)]
		fields = fields[:len(fields)-1]
	}
	text = strings.Join(fields, " ")
	for _, layout := range dateLayouts {
		if t, err := time.Parse(layout+zone, text); err == nil {
			return t.Add(-time.Duration(hours) * time.Hour).UTC(), true
		}
	}
	return time.Time{}, false
}
