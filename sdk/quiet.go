package sdk

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// A server that asks to be left alone is left alone until the time it named: by the call
// that heard it, by the next call, and by a strata that was stopped and started since. So
// the wish is kept through the Host's store and in no variable of the plugin: built as a
// file a plugin has none that lasts, and linked it would lose them at every restart, which
// would make strata rude exactly when a server had asked for quiet. Rest keeps a wish and
// Resting reads it; both are the same code for every plugin, so that every network keeps
// a wish in one form and under one bound.

// Memory is what Rest and Resting need of a Host: its clock and its store. Every Host is
// one.
type Memory interface {
	Now() time.Time
	Load(key string) ([]byte, error)
	Store(key string, value []byte, until time.Time) error
}

// Turns is what Turn needs of a Host beside its Memory: the one step of the store that two
// calls at the same moment cannot both take. Every Host is one.
type Turns interface {
	Memory
	Claim(key string, value []byte, until time.Time) (bool, error)
}

// QuietLimit is the longest a wish for quiet is kept. No honest wish reaches further: a
// service counts its allowance by the hour or the day. One that does is a mistake (seconds
// since 1970 where seconds from now were meant) or malice, and kept as it stands it would
// silence a server for years, with nothing to end it since a restart no longer does.
// After this time the server is asked once, and says so again if it still means it.
const QuietLimit = 24 * time.Hour

// quietVersion is the form of a kept wish. A value of another version is nothing kept.
const quietVersion = 1

type quiet struct {
	V     int   `json:"v"`
	Until int64 `json:"until"` // seconds since 1970
}

// quietKey is the key a wish of who lies under. who is hashed: a key is short whatever a
// server is called, and tells nothing of an address, which may carry a token.
func quietKey(who string) string { return "quiet/" + digest(who) }

// digest is the SHA-256 of a word in hex: how a server's name goes into a key.
func digest(who string) string {
	sum := sha256.Sum256([]byte(who))
	return hex.EncodeToString(sum[:])
}

// Rest keeps, through h, that who asked to be left alone for wait, counted from now. who
// names whoever asked, in words of the plugin's own that stay the same from call to call:
// a host, or a row together with its address, so that a row which is given another
// address inherits no wish. It goes into the key only as its SHA-256, and the value holds
// a time and nothing else: no secret reaches the store this way.
//
// A wait of nothing or less keeps nothing: a plugin that was told no time names its own.
// A wait beyond QuietLimit is kept as QuietLimit. A wish kept before that reaches further
// stands. An error means the store took nothing: the wish then holds for nobody, and the
// plugin says so in its trace and goes on, since nothing kept is needed for an answer.
func Rest(h Memory, who string, wait time.Duration) error {
	if wait <= 0 {
		return nil
	}
	now := h.Now()
	until := now.Add(min(wait, QuietLimit))
	until = time.Unix(until.Add(time.Second-time.Nanosecond).Unix(), 0) // whole seconds, never cut short
	if kept, _ := restingUntil(h, who, now); !until.After(kept) {
		return nil
	}
	value, err := json.Marshal(quiet{V: quietVersion, Until: until.Unix()})
	if err != nil {
		return err
	}
	return h.Store(quietKey(who), value, until)
}

// Turn takes a turn at who, for a rule that counts by the address that asks: a host that
// answers one ping a minute, an ultrapeer that bans an address at its third connection in
// a minute. Where who may be asked it notes, as Rest does, that who is left alone for wait
// from now, and returns 0: the caller asks. Where who is left alone already, by a turn
// somebody took or by a wish Rest keeps, it changes nothing and returns for how much
// longer, as Resting does: the caller asks somebody else, or says so (Paced).
//
// Of two calls that take a turn at who at the same moment one is told 0, linked and as a
// file alike: the step is the Host's (Host.Claim), and no variable of the plugin is in
// it. A turn is taken before the packet or the connection it is for, so that a call
// which breaks off has still used it. An error means the store took or told nothing: the
// plugin says so in its trace and asks as if nothing were kept.
func Turn(h Turns, who string, wait time.Duration) (time.Duration, error) {
	if wait <= 0 {
		return 0, nil
	}
	now := h.Now()
	until := now.Add(min(wait, QuietLimit))
	until = time.Unix(until.Add(time.Second-time.Nanosecond).Unix(), 0)
	value, err := json.Marshal(quiet{V: quietVersion, Until: until.Unix()})
	if err != nil {
		return 0, err
	}
	taken, err := h.Claim(quietKey(who), value, until)
	if err != nil || taken {
		return 0, err
	}
	left, err := Resting(h, who)
	if err != nil || left > 0 {
		return left, err
	}
	// What lies under the key is nothing Rest or Turn wrote, or ended between the two
	// steps: it is written over, as Rest would.
	return 0, h.Store(quietKey(who), value, until)
}

// Resting returns how much longer who wants to be left alone, and 0 where it may be asked:
// nothing is kept, the time has passed, or what is kept is not what Rest writes. The time
// is in whole seconds, cut and not rounded up, and a second at least: Rest has rounded the
// end up already, and a wish for a minute that read "another 1m1s" a moment later would
// name a time nobody asked for. An error means the store could not be read; the plugin
// then asks as if nothing were kept, and says so in its trace.
func Resting(h Memory, who string) (time.Duration, error) {
	now := h.Now()
	until, err := restingUntil(h, who, now)
	if err != nil || !until.After(now) {
		return 0, err
	}
	return max(until.Sub(now).Truncate(time.Second), time.Second), nil
}

// restingUntil reads a kept wish as a stranger's: one that was cut short, is of another
// version or reaches further than Rest would ever write is nothing kept.
func restingUntil(h Memory, who string, now time.Time) (time.Time, error) {
	value, err := h.Load(quietKey(who))
	if err != nil {
		return time.Time{}, err
	}
	var q quiet
	if json.Unmarshal(value, &q) != nil || q.V != quietVersion {
		return time.Time{}, nil
	}
	until := time.Unix(q.Until, 0)
	if !until.After(now) || until.After(now.Add(QuietLimit+time.Second)) {
		return time.Time{}, nil
	}
	return until, nil
}
