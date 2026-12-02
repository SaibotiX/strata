package irc

// What the plugin keeps: who asked to be left alone, and until when.
//
// Four things on IRC are a wish for quiet:
//
//   - A bot's "Auto-ignore activated for <nick> (<mask>) lasting 1m50s": iroffer-dinoex answers
//     nothing from that address until then, and every further request makes it longer.
//     It is kept for the bot at its server, for the time the bot named.
//   - A server's 263, "Please wait a while and try again" (RPL_TRYAGAIN): it names no
//     time, so the server is left alone for a minute, as a server that is busy.
//   - What a server says at the door instead of serving: that this address has too many
//     connections there, or comes back too fast. It names no time either. Too many at
//     once is a minute. Too many in a while is a limit that is counted, and a quarter of
//     an hour: Ergo counts the new connections of an address in a window of ten minutes
//     and turns it away until that window is over (turnedAway). The words are those the
//     common IRC server programs say.
//   - A link the server closes for "Excess Flood": strata sent more than that server
//     takes. It names no time either. A minute would bring the same lines to the same
//     server again, so it is left alone for a quarter of an hour, as a limit that is
//     counted.
//
// Each is kept through the plugin's host (sdk.Rest) and in no variable: the next call
// keeps to it, and so does a strata that was stopped and started since. Every session
// begins in connect, which asks sdk.Resting for the server first, and every bot is asked
// about through network.session, which asks for the bot: "Test it" passes both.
//
// The other thing kept is a server's certificate where the row says it is the server's
// own: sdk.FirstUse keeps that, under "trust/".

import (
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// busyRest is how long a server is left alone that said "try again", or turned strata
	// away at the door, and named no time.
	busyRest = time.Minute
	// floodRest is how long a server is left alone that closed the link for a flood, or
	// turned strata away for coming too often: a limit that is counted.
	floodRest = 15 * time.Minute
)

// rest keeps that who asked to be left alone for wait. A store that takes nothing costs a
// line in the trace and that politeness.
func rest(host sdk.Host, out sdk.Sink, who, name string, wait time.Duration) {
	if err := sdk.Rest(host, who, wait); err != nil {
		sdk.Tracef(out, "strata could not keep the wish of %s for quiet for the next time (%v).", name, err)
	}
}

// resting returns how much longer who wants to be left alone. A store that cannot be read
// counts as no wish, and the trace says so.
func resting(host sdk.Host, out sdk.Sink, who, name string) time.Duration {
	wait, err := sdk.Resting(host, who)
	if err != nil {
		sdk.Tracef(out, "What strata kept of the wish of %s for quiet cannot be read (%v): it asks as if for the first time.", name, err)
	}
	return wait
}

// ignoring reads a bot's "Auto-ignore activated for strata (STRATA!~U@HOST) lasting
// 1m50s. Further messages will increase duration.": how long it lasts, and whether the
// line is one. iroffer-dinoex writes minutes and seconds below an hour and hours and minutes
// from there on. A line that names no time it can read is a wish for an hour: longer than
// any the bot gives a first offence.
func ignoring(text string) (time.Duration, bool) {
	if !strings.HasPrefix(text, "Auto-ignore activated") {
		return 0, false
	}
	_, lasting, found := strings.Cut(text, " lasting ")
	if !found {
		return time.Hour, true
	}
	word, _, _ := strings.Cut(lasting, " ")
	word = strings.TrimRight(word, ".")
	var total time.Duration
	number, any := 0, false
	for i := 0; i < len(word); i++ {
		switch c := word[i]; {
		case isDigit(c) && number < 100000:
			number, any = number*10+int(c-'0'), true
		case c == 'h' && any:
			total, number, any = total+time.Duration(number)*time.Hour, 0, false
		case c == 'm' && any:
			total, number, any = total+time.Duration(number)*time.Minute, 0, false
		case c == 's' && any:
			total, number, any = total+time.Duration(number)*time.Second, 0, false
		default:
			return time.Hour, true
		}
	}
	if any || total <= 0 {
		return time.Hour, true
	}
	return total, true
}

// flooded reports whether the words a server closed the link with say that strata sent
// too much: "Excess Flood", as servers have long written it.
func flooded(words string) bool {
	return strings.Contains(strings.ToLower(words), "excess flood")
}

// turnedAway reads the words a server hung up with before it let strata in: whether they
// say that this address has too many connections there, or comes too often, and for how
// long the server is then left alone. Each is a sentence a server says: Ergo the first
// two, ngIRCd the third, and older servers the last two, each with "(local)" or
// "(global)" behind it.
//
// Four of them count the connections an address has open at that moment: a minute, and
// one of them may have ended. Ergo's "You have attempted to connect too many times
// within a short duration" counts the new ones in a window that begins with the first:
// 32 in ten minutes in Ergo's default configuration, and nobody from that address is let
// in until the window is over, however often it tries. A minute brings strata back to the
// same sentence: so a quarter of an hour, as for every limit that is counted.
//
// Other sentences are not read: older servers also have "Too rapid connections from
// your host", and such a link is a plain failure.
func turnedAway(words string) (time.Duration, bool) {
	words = strings.ToLower(words)
	if strings.Contains(words, "attempted to connect too many times") {
		return floodRest, true
	}
	for _, sentence := range []string{
		"too many clients from your network",
		"too many connections from your ip address",
		"too many host connections",
		"too many user connections",
	} {
		if strings.Contains(words, sentence) {
			return busyRest, true
		}
	}
	return 0, false
}

// spell says a rest the plugin names itself in the words people use for it.
func spell(wait time.Duration) string {
	switch wait {
	case busyRest:
		return "a minute"
	case floodRest:
		return "a quarter of an hour"
	}
	return wait.String()
}
