package gnutella

// Whom strata leaves alone, and until when. Each is kept through the host, under a word of
// its own for each address, so that the next call keeps to it, and the next run of strata,
// linked or as a file. A key holds an address only as its SHA-256 and ends by itself.
//
// Two kinds lie here, and they are told apart wherever they are shown. The pace is
// strata's own, the one the network's own program keeps toward hosts that answer nothing,
// or ban, to whoever comes faster: a ping a minute, a connection a minute. It is taken as a
// turn (sdk.Turn), which two calls at the same moment cannot both take, linked and as a
// file alike, and whoever is left alone by it is said with sdk.Paced: nobody asked for
// anything, and nothing failed. A wish is what an ultrapeer said at its door, 429 or 503,
// or its silence after a ban: kept with sdk.Rest under a word of its own, and said with
// sdk.Busy as that ultrapeer's failure, never as the call's.

import (
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// pingRest is how long an address is left alone after a ping. gtk-gnutella sends at
	// most one ping a minute to an address and answers one ping a minute from it,
	// whatever the ping asked for: a second one inside the minute is lost.
	pingRest = time.Minute
	// cacheRest is how long a host cache is left alone: three minutes, as gtk-gnutella
	// waits between two contacts of one cache.
	cacheRest = 180 * time.Second
	// connectRest is how long an ultrapeer is left alone after a connection, also one it
	// refused. gtk-gnutella counts every "GNUTELLA CONNECT" of an address and bans above
	// two a minute: the count starts at 1, grows by 1 with each connection and falls by 2
	// a minute, so a third connection inside a minute is a ban. One a minute stays at half
	// of what is allowed, and leaves the other half to whatever else asks from the user's
	// address.
	connectRest = time.Minute
	// banRest is how long an ultrapeer is left alone that answered 429 and named no time:
	// five minutes, gtk-gnutella's first ban.
	banRest = 5 * time.Minute
	// fullRest is how long an ultrapeer is left alone that answered 503 and named no
	// time: the minute every network of strata gives a server that is busy.
	fullRest = time.Minute
	// leafRest is how long a host is not asked again that said it is a leaf itself, and
	// no ultrapeer. gtk-gnutella sets a host that answered its handshake with 503 aside
	// for as long, 30 minutes. A program changes between leaf and ultrapeer by itself, so
	// the note must end.
	leafRest = 30 * time.Minute
	// closedRest is how long a host of a closed network is not asked again: a day, the
	// longest anything is kept here (sdk.QuietLimit). gtk-gnutella never asks such a host
	// again while it runs: it keeps such hosts on a list of set-aside hosts that does not
	// expire.
	closedRest = sdk.QuietLimit
)

// pinged and connected are the words a pace is kept under, wished the word of what an
// ultrapeer asked for, and aside the word of a host that is nobody a leaf can ask: one
// that said it is a leaf itself, or one of a closed network.
func pinged(addr string) string    { return "ping " + addr }
func connected(addr string) string { return "connect " + addr }
func wished(addr string) string    { return "quiet " + addr }
func aside(addr string) string     { return "aside " + addr }

// resting returns how much longer somebody is left alone, and 0 where it may be asked. A
// store that cannot be read counts as nothing kept, and the trace says so once.
func (c *call) resting(who string) time.Duration {
	wait, err := sdk.Resting(c.n.host, who)
	if err != nil {
		c.unreadable(err)
	}
	return wait
}

// claim takes the turn at somebody: where it may be written to now, it is noted at once
// that it is left alone for rest from now, before the packet or the connection, so that a
// call that breaks off still counts. It returns how much longer the address is left alone,
// and 0 where this call may write to it. The step is the host's (sdk.Turn): of two calls
// at the same moment one is told 0, linked and as a file alike. A store that fails takes
// no turn: the trace says so once, and the call asks as if nothing were kept.
func (c *call) claim(who string, rest time.Duration) time.Duration {
	wait, err := sdk.Turn(c.n.host, who, rest)
	if err != nil {
		c.unkeepable(err)
		return 0
	}
	return wait
}

// claimPing is claim for a ping. A row that is written by name and the address its name
// led to are one host, and a host answers one ping a minute however it is addressed.
// Without this, a search could ping a cache's own ultrapeer at its address, and "Test
// it" ping the cache by its name within the same minute, and get no answer.
//
// So the host's minute is one turn, taken at its address wherever that is known: a row by
// name takes it there before it takes its own, and an ultrapeer that is kept under such
// an address first looks whether the row rests. Two calls that come to one host by its two
// words at the same moment then meet at one word, and one of them pings. Where a row's
// address is not known before its packet, because the row never answered or its name
// leads elsewhere now, the turn at the address is taken once the packet has left, when
// the socket says where it went (lead, in.go).
//
// gone says that the host stayed silent under its other word in this very call: it is not
// there any more, or its name leads elsewhere now, which only a packet to the name tells.
func (c *call) claimPing(t *target, gone bool) time.Duration {
	if gone {
		t.also = ""
	}
	switch {
	case t.also == "":
	case t.row != nil:
		// A row by name: its own word by a look, then the host's minute at its address.
		if wait := c.resting(pinged(t.addr)); wait > 0 {
			return wait
		}
		if wait := c.claim(pinged(t.also), pingRest); wait > 0 {
			return wait
		}
	default:
		if wait := c.resting(pinged(t.also)); wait > 0 {
			return wait
		}
	}
	return c.claim(pinged(t.addr), pingRestOf(t))
}

// rest notes that somebody is left alone for wait from now: an ultrapeer's wish, or the
// other word of a host that answered a ping. A store that takes nothing costs a line in
// the trace and that politeness.
func (c *call) rest(who string, wait time.Duration) {
	if err := sdk.Rest(c.n.host, who, wait); err != nil {
		c.unkeepable(err)
	}
}

// spokenTime reads the time an ultrapeer names when it turns strata away: what
// gtk-gnutella writes into its status line, "Banned for 5m 0s", as numbers each with the
// letter of its unit. It returns 0 where no time is named. No header is read for it: no
// known refusal of this handshake carries "Retry-After".
func spokenTime(reason string) time.Duration {
	_, said, found := strings.Cut(strings.ToLower(reason), "banned for ")
	if !found {
		return 0
	}
	units := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}
	var total time.Duration
	for _, word := range strings.Fields(said) {
		digits := strings.TrimRightFunc(word, func(r rune) bool { return !unicode.IsDigit(r) })
		unit, known := units[word[min(len(digits), len(word)-1)]]
		amount, err := strconv.Atoi(digits)
		if err != nil || !known || len(word) != len(digits)+1 || amount < 0 || amount > 100000 {
			break
		}
		total += time.Duration(amount) * unit
	}
	return min(total, sdk.QuietLimit)
}
