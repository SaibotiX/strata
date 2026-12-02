package kad

// How words become a question: Kad finds a file by one word of its name, the word under
// whose MD4 the file's holders published it, and has the node filter by the others.

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk/md4"
)

// cuts are the characters a name is cut into words at, by whoever publishes a file and by
// whoever looks for one, as aMule cuts them.
const cuts = " ()[]{}<>,._-!?:;\\/\""

// maxOthers bounds the words sent along for the node to filter by, in bytes: a question
// is one small packet.
const maxOthers = 200

// keyword works out what a question by words asks: the word whose MD4 is the target,
// and the other words as one text for the node to filter by. ok is false where no word
// can be asked by.
//
// The words are lower-cased and cut at the characters aMule cuts at. A word below 3 bytes
// in UTF-8 is no key. The key is the first word, unless a longer one was typed as a word
// of its own, between spaces and without one of those characters in it: aMule does so for
// words that must all occur, since longer words are rarer, which spares the nodes that
// index the words every name has. A file's name typed as it is, "a.b-c.iso", is so asked
// for by its first word and never by its ending, which no publisher indexes. The other
// words go along once each, also the short ones: the node looks for each inside the name.
func keyword(text string) (word, others string, ok bool) {
	text = strings.ToLower(strings.ToValidUTF8(text, " "))
	cut := func(r rune) bool { return strings.ContainsRune(cuts, r) || unicode.IsSpace(r) || unicode.IsControl(r) }
	var words []string
	for _, w := range strings.FieldsFunc(text, cut) {
		if !slices.Contains(words, w) {
			words = append(words, w)
		}
	}
	for _, w := range words {
		if len(w) >= 3 {
			word = w
			break
		}
	}
	if word == "" {
		return "", "", false
	}
	for _, term := range strings.Fields(text) {
		if n := utf8.RuneCountInString(term); n >= 3 && n > utf8.RuneCountInString(word) && !strings.ContainsFunc(term, cut) {
			word = term
		}
	}
	for _, w := range words {
		if w != word && len(others)+1+len(w) <= maxOthers {
			others = strings.TrimPrefix(others+" "+w, " ")
		}
	}
	return word, others, true
}

// wordTarget is the key a word is published under: the MD4 of its bytes in UTF-8.
func wordTarget(word string) (target id) {
	h := md4.New()
	h.Write([]byte(word))
	copy(target[:], h.Sum(nil))
	return target
}

// matches says whether a file's name holds every word that was asked for, as the node
// was asked to see to. A node that sends files of other names is not believed.
func matches(name, word, others string) bool {
	name = strings.ToLower(name)
	if !strings.Contains(name, word) {
		return false
	}
	for w := range strings.FieldsSeq(others) {
		if !strings.Contains(name, w) {
			return false
		}
	}
	return true
}
