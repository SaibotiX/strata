package directconnect

// When a hub lets the same nick log in again.
//
// strata logs in anew for every question, and two kinds of NMDC hub software count the
// seconds between two logins of one nick, as they come configured:
//
//   - Verlihub bans a nick for 60 seconds at every login, "Reconnecting too fast". A
//     second login inside that minute is turned away in a line of chat.
//   - PtokaX turns away, for 10 seconds, a nick that left after less than 10 seconds:
//     "Please wait <n> seconds before reconnect."
//
// A hub names its software in its "$Lock". So when strata leaves such a hub it keeps the
// moment from which the nick is let in again, through its host and with that moment as
// the value's end, and before the next conversation it waits until then (Host.Wait). That
// is the one wait of this plugin, and why its manifest names a patience of its own. ADC
// hub software keeps no such time.
//
// What is kept is a memory: without it the hub says its "wait" itself, and that is the
// row's failure.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	verlihubEvery = 60 * time.Second
	ptokaxStay    = 10 * time.Second
	// margin is added to either: Verlihub counts in whole seconds.
	margin = time.Second
	// againVersion is the form of what is kept. A value of another version is nothing kept.
	againVersion = 1
)

// rule is what a kind of hub software wants between two logins.
type rule int

const (
	noRule rule = iota
	verlihub
	ptokax
)

// ruleOf reads the software out of a hub's "$Lock", where both name themselves.
func ruleOf(lock []byte) rule {
	text := strings.ToLower(string(lock[:min(len(lock), 400)]))
	switch {
	case strings.Contains(text, "verlihub"):
		return verlihub
	case strings.Contains(text, "ptokax"):
		return ptokax
	}
	return noRule
}

type keptAgain struct {
	V     int    `json:"v"`
	Until int64  `json:"until"` // seconds since 1970
	Why   string `json:"why"`
}

// againKey is the key of one nick at one hub: hashed, so that a key is short and tells
// nothing of either.
func againKey(h hub) string {
	sum := sha256.Sum256([]byte(h.addr + "\x00" + h.nick))
	return "again/" + hex.EncodeToString(sum[:])
}

// await waits until the hub's software lets the nick log in again, if strata was there a
// moment ago. A store that cannot be read costs a line in the trace: the hub is then asked
// at once, and says itself what it wants.
func (n *network) await(ctx context.Context, out sdk.Sink, h hub) error {
	value, err := n.host.Load(againKey(h))
	if err != nil {
		sdk.Tracef(out, "What strata kept of its last login at %s cannot be read (%v): it asks as if for the first time.", h.addr, err)
		return nil
	}
	var kept keptAgain
	if json.Unmarshal(value, &kept) != nil || kept.V != againVersion {
		return nil
	}
	// Read as a stranger's: a time further off than this plugin would ever write is none.
	wait := time.Unix(kept.Until, 0).Sub(n.host.Now())
	if wait <= 0 || wait > verlihubEvery+margin {
		return nil
	}
	wait = (wait + time.Second - 1).Truncate(time.Second)
	sdk.Tracef(out, "%s is asked in %s: strata was there a moment ago, and %s", h.addr, wait, clean(kept.Why, 200))
	return n.host.Wait(ctx, wait)
}

// left keeps, when strata leaves an NMDC hub it was logged in to, from when the hub's
// software lets the nick in again.
func (s *session) left() {
	now := s.net.host.Now()
	var until time.Time
	why := ""
	switch {
	case s.rule == verlihub:
		until, why = s.loggedAt.Add(verlihubEvery+margin), "its software, Verlihub, lets a nick log in once in 60 seconds."
	case s.rule == ptokax && now.Sub(s.loggedAt) < ptokaxStay:
		until, why = now.Add(ptokaxStay+margin), "its software, PtokaX, wants 10 seconds before a nick that stayed for less comes back."
	}
	if !until.After(now) {
		return
	}
	value, err := json.Marshal(keptAgain{V: againVersion, Until: until.Unix(), Why: why})
	if err == nil {
		err = s.net.host.Store(againKey(s.hub), value, until)
	}
	if err != nil {
		sdk.Tracef(s.out, "strata could not keep when it may log in at %s again (%v).", s.hub.addr, err)
	}
}
