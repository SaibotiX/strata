package ed2k

// A server's wish to be left alone, and how long strata keeps to it.
//
// The protocol has no message that names a time or asks a client to come back later: a
// server that turns a client away says why in a line of text and hangs up. One such line
// is about how often a client asks. The server software most of the network runs puts an
// address that sent too many requests on a list and answers every login from it with
// "Connection refused. Your IP is currently blacklisted."; the address stays on that list
// "for at least" a time its keeper sets, 3600 seconds unless changed. Logging in again
// within that time is what the server asked not to get, and strata logs in anew for every
// question: so such a server is left alone for that hour, by this call, the next, and a strata that was started
// again. It is kept through the plugin's host (sdk.Rest) and in no variable.
//
// Every other refusal (a server that is full, a client it finds too old, a low id it
// does not want) says nothing about time, and nothing is kept of it.

import (
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// blackRest is how long a server is left alone that says it has strata's address on its
// list: the time such a server keeps an address there unless its keeper chose another.
const blackRest = time.Hour

// blacklisted says a server's words name its list of addresses that asked too often.
func blacklisted(said []string) bool {
	for _, line := range said {
		if strings.Contains(strings.ToLower(line), "blacklist") {
			return true
		}
	}
	return false
}

// rest notes that the server of a session is to be left alone for blackRest. A store that
// takes nothing costs a line in the trace and that politeness.
func (s *session) rest() {
	if err := sdk.Rest(s.net.host, s.addr, blackRest); err != nil {
		sdk.Tracef(s.out, "strata could not keep the wish of %s for quiet for the next time (%v).", s.addr, err)
	}
}

// resting returns how much longer a server wants to be left alone, rounded up to seconds.
// A store that cannot be read counts as no wish, and the trace says so. A server is its
// address: a row that is given another address is another server, which said nothing.
func (n *network) resting(out sdk.Sink, addr string) time.Duration {
	wait, err := sdk.Resting(n.host, addr)
	if err != nil {
		sdk.Tracef(out, "What strata kept of the wish of %s for quiet cannot be read (%v): it asks as if for the first time.", addr, err)
	}
	return wait
}
