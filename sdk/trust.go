package sdk

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Trust on first use is how a network whose servers make their own certificates knows a
// server again: the first certificate a server shows is taken, and from then on that
// server is the one that shows it. Gemini's specification asks for exactly this, and says
// what is kept: the certificate's fingerprint and the time it ends, for a host and its
// port. Hubs without a keyprint, IRC servers and FTP servers with certificates of their
// own are known the same way. FirstUse is that rule, the same code for every plugin, kept
// through the Host's store: a plugin has no variable that lasts, and a certificate trusted
// anew at every start would be no trust at all.

// trustVersion is the form of a kept certificate. A value of another version is nothing
// kept.
const trustVersion = 1

type trusted struct {
	V           int    `json:"v"`
	Fingerprint string `json:"fingerprint"`
	NotAfter    int64  `json:"not_after"` // seconds since 1970
	Since       int64  `json:"since"`     // seconds since 1970
}

// trustKey is the key the certificate of who lies under: hashed, as a wish for quiet is.
func trustKey(who string) string { return "trust/" + digest(who) }

// FirstUse decides whether the server at the far end of conn is the one who was before,
// and returns since when its certificate is known: this moment where it is taken now. It
// is called on a connection of the mode Unverified before anything is sent on it, with who
// as the server's host and port in one spelling ("capsule.example:1965"): that is what a
// certificate is kept for. An error means that the server is not trusted: the plugin
// closes the connection and fails that source, or that link, with the error.
//
// The rule, with h's clock as the time:
//
//   - Nothing is kept for who: the certificate is taken, and kept until it ends by its own
//     word (Certificate.NotAfter). One that has ended already is taken and not kept.
//   - The certificate is the one kept: the server is known.
//   - It is another one, and the public authorities vouch for it (Certificate.Vouched):
//     taken and kept in the other's place. A server whose certificate an authority renews
//     every few weeks is so never mistaken for a stranger.
//   - It is another one, nobody vouches for it, and the one kept has not ended: refused,
//     with ErrUnreachable. Its operator replaced it early, or somebody stands between this
//     computer and the server; nothing tells the two apart, so the sentence names the
//     user's way on: strata's Networks page has a network forget the certificates it
//     knows. What was kept stays.
//
// Once the kept certificate has ended it is gone from the store, and the next one is a
// first use. A store that cannot be read or takes nothing fails the call for a certificate
// nobody vouches for: one that cannot be remembered would be trusted anew each time. One
// the public authorities vouch for is taken all the same, as known since this moment: it
// is trusted on their word, as the mode TLS trusts it, and by no memory. The keys begin
// with "trust/": a plugin keeps nothing else under that word.
func FirstUse(h Memory, who string, conn Conn) (since time.Time, err error) {
	shown, encrypted := conn.Certificate()
	if !encrypted {
		return time.Time{}, errors.New("the connection is not encrypted: there is no certificate to know the server by")
	}
	now := h.Now()
	value, err := h.Load(trustKey(who))
	if err != nil && shown.Vouched {
		return time.Unix(now.Unix(), 0).UTC(), nil
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("the server is not trusted: which certificate it showed before could not be read (%v)", err)
	}
	var kept trusted
	known := json.Unmarshal(value, &kept) == nil && kept.V == trustVersion && time.Unix(kept.NotAfter, 0).After(now)
	switch {
	case known && kept.Fingerprint == shown.Fingerprint:
		return time.Unix(kept.Since, 0).UTC(), nil
	case known && !shown.Vouched:
		return time.Time{}, fmt.Errorf("%w: no trusted encrypted connection: the server shows another certificate (SHA-256 %s) "+
			"than the one strata has known since %s, which holds until %s. Its operator replaced it early, or somebody "+
			"stands between this computer and the server. If you know that its operator replaced it, have this network "+
			"forget the certificates it knows, on the Networks page: the next one is then taken as the first was",
			ErrUnreachable, shown.Fingerprint,
			time.Unix(kept.Since, 0).UTC().Format(time.DateOnly), time.Unix(kept.NotAfter, 0).UTC().Format(time.DateOnly))
	}
	value, err = json.Marshal(trusted{V: trustVersion, Fingerprint: shown.Fingerprint, NotAfter: shown.NotAfter.Unix(), Since: now.Unix()})
	if err == nil {
		err = h.Store(trustKey(who), value, time.Unix(shown.NotAfter.Unix(), 0))
	}
	if err != nil && !shown.Vouched {
		return time.Time{}, fmt.Errorf("the server is not trusted: which certificate it shows could not be kept (%v)", err)
	}
	return time.Unix(now.Unix(), 0).UTC(), nil
}
