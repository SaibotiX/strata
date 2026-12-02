package directconnect

// A hub's wish to be left alone, and how long strata keeps to it.
//
// ADC names a time: a status "temporarily banned" and the word that a session is over both
// carry "TL", the seconds "until reconnect is allowed", and -1 for never (ADC
// specification, 5.3.1 and 5.3.12). strata logs in anew for every question, so a hub that
// named a time is not connected to before it has passed, by a search, a question about a
// file or "Test it", in this run of strata or a later one, linked or as a file: the wish
// is kept through the plugin's host (sdk.Rest), for a day at most. A ban for good is kept
// for that day: after it the hub is asked once, and says so again if it still means it.
//
// A hub that is full names no time, in either protocol. It gets fullRest.
//
// NMDC names no time at all: a hub that bans says so in a line of chat, in its keeper's
// words and language, and hangs up. Nothing is read out of such a line and nothing is
// kept of it: the hub's words are that row's failure, and the next question asks again.

import (
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// fullRest is how long a hub is left alone that said it is full: long enough to spare it
// the next question's knock, short enough that a hub one user has left is found again
// soon. It is the time every network of strata gives a server that is busy and names none.
const fullRest = time.Minute

// rest notes that the hub of a session asked to be left alone for wait. A hub is its host
// and port: a row that is given another address inherits nothing, and a second row at the
// same hub keeps to the same wish. A store that takes nothing costs a line in the trace
// and that politeness.
func (s *session) rest(wait time.Duration) {
	if err := sdk.Rest(s.net.host, s.hub.addr, wait); err != nil {
		sdk.Tracef(s.out, "strata could not keep the wish of %s for quiet for the next time (%v).", s.hub.addr, err)
	}
}

// resting returns how much longer a hub wants to be left alone, rounded up to seconds. A
// store that cannot be read counts as no wish, and the trace says so.
func (n *network) resting(out sdk.Sink, h hub) time.Duration {
	wait, err := sdk.Resting(n.host, h.addr)
	if err != nil {
		sdk.Tracef(out, "What strata kept of the wish of %s for quiet cannot be read (%v): it asks as if for the first time.", h.addr, err)
	}
	return wait
}
