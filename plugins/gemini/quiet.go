package gemini

// A server's wish to be left alone, and how long strata keeps to it.
//
// Gemini has one such wish, status 44: "The server is requesting the client to slow down
// requests, and SHOULD use an exponential back off, where subsequent delays between
// requests are doubled until this status no longer returned" (protocol specification
// 0.24.1, geminiprotocol.net). It names no time. The specification of 2020 did: the text
// behind the status was "an integer number of seconds which the client must wait", and
// servers still say one: Molly Brown writes "44 <n> second cool down, please!" (and shuts out for hours whoever
// goes on asking), Jetforce "44 Rate limit exceeded, wait <n> seconds.". So a time a server
// names is kept to, and where it names none strata waits a minute and twice as long each
// time the status comes again.
//
// The wish is kept through the plugin's host (sdk.Rest) and in no variable: the next call
// keeps to it, and so does a strata that was stopped and started since.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// firstRest is how long a server is left alone that said "slow down" and no time:
// a minute, as for a server that is simply busy.
const firstRest = time.Minute

// secondsNamed finds the time in what a server wrote behind 44: a number alone, or a
// number before the word "second".
var secondsNamed = regexp.MustCompile(`^\s*([0-9]{1,6})\s*$|(?i)\b([0-9]{1,6}) ?seconds?\b`)

// named returns the time a server named with its 44, and 0 where it named none.
func named(meta string) time.Duration {
	m := secondsNamed.FindStringSubmatch(meta)
	if m == nil {
		return 0
	}
	seconds, _ := strconv.Atoi(m[1] + m[2])
	return time.Duration(seconds) * time.Second
}

// backoffVersion is the form of a kept back-off. A value of another version is nothing
// kept.
const backoffVersion = 1

type backoff struct {
	V    int   `json:"v"`
	Wait int64 `json:"wait"` // seconds the server was last left alone for
}

// backoffKey is where the last wait for a server lies that named no time. The server is
// hashed, as sdk.Rest hashes it. The keys under "quiet/" and "trust/" are the contract's.
func backoffKey(who string) string {
	sum := sha256.Sum256([]byte(who))
	return "slower/" + hex.EncodeToString(sum[:])
}

// slowDown keeps the wish of the server at t for quiet and returns how long it is left
// alone. A store that cannot be read or takes nothing costs a line in the trace and that
// politeness, never an answer.
func (n *network) slowDown(out sdk.Sink, t target, meta string) time.Duration {
	who := t.addr()
	wait := named(meta)
	if wait == 0 {
		wait = firstRest
		value, err := n.host.Load(backoffKey(who))
		if err != nil {
			sdk.Tracef(out, "How long %s was left alone the last time cannot be read (%v): strata waits as if for the first time.", t.name(), err)
		}
		var kept backoff
		if json.Unmarshal(value, &kept) == nil && kept.V == backoffVersion && kept.Wait > 0 {
			wait = min(2*time.Duration(kept.Wait)*time.Second, sdk.QuietLimit)
		}
		// The doubling ends "until this status no longer returned": it is forgotten once the
		// server was not heard to say 44 for twice the wait after the wait was over.
		value, err = json.Marshal(backoff{V: backoffVersion, Wait: int64(wait / time.Second)})
		if err == nil {
			err = n.host.Store(backoffKey(who), value, n.host.Now().Add(3*wait))
		}
		if err != nil {
			sdk.Tracef(out, "strata could not keep how long it leaves %s alone (%v): the next wait is not doubled.", t.name(), err)
		}
	}
	wait = min(wait, sdk.QuietLimit)
	if err := sdk.Rest(n.host, who, wait); err != nil {
		sdk.Tracef(out, "strata could not keep the wish of %s for quiet for the next time (%v).", t.name(), err)
	}
	return wait
}

// resting returns how much longer the server at t wants to be left alone. A store that
// cannot be read counts as no wish, and the trace says so.
func (n *network) resting(out sdk.Sink, t target) time.Duration {
	wait, err := sdk.Resting(n.host, t.addr())
	if err != nil {
		sdk.Tracef(out, "What strata kept of the wish of %s for quiet cannot be read (%v): it asks as if for the first time.", t.name(), err)
	}
	return wait
}
