package web

import (
	"errors"
	"net/url"
	"strings"
	"unicode/utf8"
)

// address adds the plugin's own parameters to an address the user typed. It returns the
// address to request and the one to show: a typed address may carry a login or a key, so
// its user part and its own parameters are never shown.
func address(typed string, mine url.Values) (target, shown string, err error) {
	u, err := webURL(typed)
	if err != nil {
		return "", "", err
	}
	all := u.Query()
	hidden := ""
	if len(all) > 0 {
		hidden = "&…"
	}
	for key, values := range mine {
		all[key] = values
	}
	u.RawQuery, u.Fragment = all.Encode(), ""
	return u.String(), show(u) + "?" + mine.Encode() + hidden, nil
}

// webURL parses an address and accepts it only if it is one a web request can go to. A host
// name that is not text (an address can smuggle any byte into it) is none.
func webURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || !utf8.ValidString(u.Host) {
		return nil, errNotWeb
	}
	return u, nil
}

var errNotWeb = errors.New("not a web address (http or https)")

// show renders an address for a trace or an error. An address that did not come from this
// plugin (a link, a redirect target, a typed setting) may carry a login or a signed token,
// so only what cannot be one is shown: no user, no password, no parameters, no fragment.
func show(u *url.URL) string {
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String()
}

// shownLink is show for a whole link, with a mark where parameters were left out.
func shownLink(u *url.URL) string {
	if u.RawQuery != "" {
		return show(u) + "?…"
	}
	return show(u)
}

// canonical renders an address an index gave for a copy as the copy's locator: one spelling
// for one address, with the host in lower case, and without the fragment, which names a
// place inside the copy.
func canonical(u *url.URL) string {
	c := *u
	c.Host, c.Fragment, c.RawFragment = strings.ToLower(u.Host), "", ""
	return c.String()
}

// hostOf returns the host name in an address, for traces, errors and pauses.
func hostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" {
		return "the server"
	}
	return strings.ToLower(u.Hostname())
}

// holderOf names who answered: the host of the address the answer came from.
func holderOf(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}
