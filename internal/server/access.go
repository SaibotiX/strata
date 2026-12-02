package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// access decides who may talk to the local service. The service holds the user's logins
// and asks networks in the user's name, so three kinds of stranger must stay out:
//
//   - other websites, which can make the user's browser send requests to 127.0.0.1;
//   - names that are made to resolve to 127.0.0.1 (DNS rebinding);
//   - other people and other programs' web pages on the same computer.
//
// The user is whoever presents the session token in an Authorization header. A page can
// only send that header to its own origin, and strata's pages keep the token in storage
// that belongs to this origin, port included. No cookie is used: a browser would send it
// to every other port of 127.0.0.1 as well.
// The launcher's side of this, and how it tells strata from another program on strata's
// address, is in launcher.go.
type access struct {
	token string // the session token
	port  string // the port the service listens on

	mu    sync.Mutex
	codes map[string]time.Time // one-time entry codes and when they expire
	now   func() time.Time
}

// codeLife is how long an entry code can be redeemed. It only has to survive the time a
// browser takes to open.
const codeLife = 2 * time.Minute

// securityHeaders are sent with every response: the interface may load and contact only
// the local service itself, may not be framed, and leaks no address to sites it links to.
var securityHeaders = map[string]string{
	"Content-Security-Policy": "default-src 'self'; img-src 'self' data:; object-src 'none'; " +
		"base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
	"X-Content-Type-Options":       "nosniff",
	"X-Frame-Options":              "DENY",
	"Referrer-Policy":              "no-referrer",
	"Cross-Origin-Resource-Policy": "same-origin",
}

// wrap applies the rules that hold for every request, then hands over to next.
func (a *access) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name, value := range securityHeaders {
			w.Header().Set(name, value)
		}
		if !a.ownHost(r.Host) {
			http.Error(w, "strata answers only on this computer, at 127.0.0.1.", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ownHost reports whether the Host header names this service. A page on another name that
// was pointed at 127.0.0.1 still sends its own name here, and is refused.
func (a *access) ownHost(hostport string) bool {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil || port != a.port {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// newCode returns a code that can be exchanged once, soon, for the session token. The
// launcher puts it into the address it opens, so the token itself never appears in an
// address, the history or a suggestion.
func (a *access) newCode() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	code := hex.EncodeToString(raw)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	for old, expires := range a.codes {
		if now.After(expires) {
			delete(a.codes, old)
		}
	}
	if a.codes == nil {
		a.codes = map[string]time.Time{}
	}
	a.codes[code] = now.Add(codeLife)
	return code, nil
}

// redeem exchanges an entry code for the session token. A code works once.
func (a *access) redeem(code string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	expires, ok := a.codes[code]
	delete(a.codes, code)
	if !ok || a.now().After(expires) {
		return "", false
	}
	return a.token, true
}

// api guards everything that reads or changes the user's data or asks a network.
func (a *access) api(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || bearer == "" || subtle.ConstantTimeCompare([]byte(bearer), []byte(a.token)) != 1 {
			writeError(w, http.StatusUnauthorized, "This strata is locked. Open it from its launcher.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// arrivedFromElsewhere reports whether a page request was started by another site. Such a
// visit must not make strata ask networks by itself: the page it gets waits for a click.
func arrivedFromElsewhere(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "cross-site", "same-site":
		return true
	}
	return false
}
