package irc

// How fast strata speaks, and how long it listens.
//
// An IRC server counts what a client sends: it "penalize[s] the client by 2 seconds for
// each message" and reads on only "while the timer is less than ten seconds ahead of the
// current time" (RFC 1459 section 8.10). So five lines may go at once, and from then on
// one every two seconds. Servers keep such a count each in its own way, and none of them
// hangs up on a client that keeps the RFC's. strata counts its own lines by the RFC's
// rule, the strictest of them, and waits through its host before a line that would put
// it more than ten seconds ahead.
//
// A bot counts too. By default iroffer-dinoex answers a user's request about one line every two
// seconds, ignores everybody, without a word, once more than six requests reached it
// within ten seconds, and ignores one user from the tenth request on, counted down by one
// every ten seconds. So strata sends a bot few requests in one question: see infoMost.

import (
	"context"
	"time"
)

const (
	// linePenalty and aheadMost are the server's count: two seconds a line, ten ahead.
	linePenalty = 2 * time.Second
	aheadMost   = 10 * time.Second

	// talkPatience is what one session of a question gets in all, from the attempt to
	// connect to QUIT: the manifest names 75 seconds for a question (questionPatience),
	// and what is left of them is for the goodbye and for reporting. Sixty are what the
	// fullest question needs: a login, the mark of a bot, a channel, a search and the
	// facts of two packs, or of one whose number shifted, do not fit 45. Ten more are for
	// what a public server does before its welcome and a local server does not: it looks
	// up the name of the address and asks it who is calling (ident), and can wait up to ten
	// seconds for answers that never come.
	talkPatience = 70 * time.Second
	// questionPatience is what the manifest names for a question, in seconds.
	questionPatience = 75
	// checkPatience is what the session of "Test it" gets: a check has the 45 seconds of
	// every network (sdk.DefaultPatience), and needs a login, a join and one question.
	checkPatience = 40 * time.Second
	// stepPatience is what a server gets to answer one step on the way in: the greeting,
	// the capabilities, the login, the welcome, a join.
	stepPatience = 15 * time.Second
	// motdPatience is how long strata reads on after the welcome for what the server says
	// of itself (005) before it goes on without.
	motdPatience = 5 * time.Second
	// answerPatience is how long a bot gets to begin its answer. A bot sends everybody's
	// lines through one queue, two seconds a line: its first line can take several
	// seconds.
	answerPatience = 15 * time.Second
	// lull is the silence that ends an answer which has no last line of its own: iroffer-dinoex
	// says neither where the packs that match a search end nor where the facts of a pack
	// do. Its lines come two seconds apart, so five seconds without one is the end, also
	// at a bot set to three seconds a line.
	lull = 5 * time.Second
	// quitPatience is how long strata waits for a server to hang up after QUIT.
	quitPatience = 2 * time.Second

	// infoMost is how many packs one bot is asked the facts of (XDCC INFO) in one question.
	// The facts of a pack are six to eight lines, so twelve to sixteen seconds of a
	// question's seventy; and with the search that is three requests, half of what makes
	// iroffer-dinoex ignore everybody for a while.
	infoMost = 2
	// infoTime is what must be left of a session for one more XDCC INFO to be worth
	// sending: its eight lines, two seconds apart.
	infoTime = 16 * time.Second
	// infoBehind is what must be left on top where the bot is still in the middle of
	// another answer: four more lines of that one come first.
	infoBehind = 8 * time.Second
	// searchMost is how many names one bot is searched for in one question: the file's,
	// and that of a copy known under another name.
	searchMost = 2
)

// pace counts the lines of one session as its server does.
type pace struct {
	timer time.Time // the server's message timer for this client, as strata reckons it
}

// before returns how long to wait before the next line may be sent at now.
func (p *pace) before(now time.Time) time.Duration {
	timer := p.timer
	if timer.Before(now) {
		timer = now
	}
	return max(timer.Add(linePenalty).Sub(now)-aheadMost, 0)
}

// count counts a line that is sent at now.
func (p *pace) count(now time.Time) {
	if p.timer.Before(now) {
		p.timer = now
	}
	p.timer = p.timer.Add(linePenalty)
}

// pause waits through the host, and says what for.
func (s *session) pause(ctx context.Context, wait time.Duration) error {
	if wait <= 0 {
		return nil
	}
	s.note("waiting " + wait.Round(100*time.Millisecond).String() + ": a server counts two seconds for each line and lets nobody run more than ten ahead")
	return s.host.Wait(ctx, wait)
}
