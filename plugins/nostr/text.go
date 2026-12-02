package nostr

import (
	"strings"
	"unicode"
)

// clean makes text a stranger wrote fit to show: valid UTF-8, on one line, without
// characters that do not print or that turn the direction of text, and no longer than most
// runes. Everything a relay or an event says passes through here before a person sees it.
func clean(wire string, most int) string {
	words := strings.FieldsFunc(strings.ToValidUTF8(wire, "�"), func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	})
	text := []rune(strings.Join(words, " "))
	if len(text) > most {
		return strings.TrimRight(string(text[:most]), " ") + "…"
	}
	return string(text)
}

// maxWords is the most of the user's words sent to a relay, in bytes.
const maxWords = 400

// wordsOf makes the words the user typed fit to send: valid UTF-8 on one line, of bounded
// length. They travel as a JSON string inside a frame with a length, so no character in
// them can end either early.
func wordsOf(typed string) string {
	words := strings.Join(strings.FieldsFunc(strings.ToValidUTF8(typed, " "), func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " ")
	if len(words) > maxWords {
		words = strings.TrimSpace(strings.ToValidUTF8(words[:maxWords], ""))
	}
	return words
}
