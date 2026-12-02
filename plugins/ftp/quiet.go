package ftp

// A server's wish to be left alone, and how long strata keeps to it.
//
// In FTP a wish for quiet is what a server says instead of serving, before the login is
// complete (RFC 959 section 4.2): the greeting 120, "Service ready in nnn minutes"; the
// greeting 421, with which a server that is full or shut turns everybody away; and a 421
// in answer to a command on the way in (FEAT, AUTH, HOST, USER, PASS: "too many users").
// What a server says later is no such wish, and nothing is kept of it: a 421 there ends
// one conversation (it was idle, the server is shut down), and any other 4yz reply is
// about one file ("the action did not take place, but the error is temporary").
//
// The wish is kept through the plugin's host (sdk.Rest) and in no variable: the next call
// keeps to it, and so does a strata that was stopped and started since.

import (
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// shortRest is how long a server is left alone that said no time. FTP has one way to name
// a time, the minutes of a greeting 120, and a server that is full says 421 and no more.
// Reference clients try such a server again after half a minute to some minutes; a minute
// is long enough to spare it the next survey's knock, and short enough that a server whose
// last user left is found again soon.
const shortRest = time.Minute

// who is the name a server's wish is kept under: host and port, as each (ftp.go) tells
// one server from another when it keeps strata to one connection there. Neither the
// login nor the row is part of it: a server that takes no more connections means it for
// every row and link that leads to it, and a row that is given another address inherits
// nothing. A server on another port of the same host is another program, which was not
// heard to say anything.
func who(t target) string { return t.addr() }

// rest notes that the server asked to be left alone for wait; 0 means it did not say how
// long. A store that takes nothing costs a line in the trace and that politeness.
func (s *session) rest(wait time.Duration) {
	if wait <= 0 {
		wait = shortRest
	}
	if err := sdk.Rest(s.host, who(s.t), wait); err != nil {
		sdk.Tracef(s.out, "strata could not keep the wish of %s for quiet for the next time (%v).", s.t.name(), err)
	}
}

// resting returns how much longer the server of t wants to be left alone, rounded up to
// seconds. A store that cannot be read counts as no wish, and the trace says so.
func resting(host sdk.Host, out sdk.Sink, t target) time.Duration {
	wait, err := sdk.Resting(host, who(t))
	if err != nil {
		sdk.Tracef(out, "What strata kept of the wish of %s for quiet cannot be read (%v): it asks as if for the first time.", t.name(), err)
	}
	return wait
}
