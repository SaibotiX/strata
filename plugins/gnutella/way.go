package gnutella

// The rows: ways into the network. A host cache is asked by a ping who is there; a host
// the user knows is pinged too, and connected to as an ultrapeer.

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

const (
	// cacheKind is a UDP host cache, hostKind a Gnutella host the user knows. The ids of
	// the kinds and of their one field are for good.
	cacheKind    = "cache"
	hostKind     = "host"
	addressField = "address"
	// defaultPort is used where a row names none: "The default Gnutella port is 6346"
	// (Gnutella protocol 0.6 draft, 2.1).
	defaultPort = 6346
)

// way is one row that can be asked.
type way struct {
	row  sdk.Source
	addr string // "host:port", as it is written to and shown
}

func (w way) cache() bool { return w.row.Kind == cacheKind }

// ways returns the rows whose address can be asked, and reports the others as failed.
func (c *call) ways() []way {
	var usable []way
	for _, row := range c.n.host.Settings().Sources {
		if row.Kind != cacheKind && row.Kind != hostKind {
			continue
		}
		addr, err := rowAddress(row.Values[addressField])
		if err != nil {
			c.out.Failed(row.ID, fmt.Errorf("%w: %v", sdk.ErrNotReady, err))
			continue
		}
		usable = append(usable, way{row: row, addr: addr})
	}
	return usable
}

// rowAddress reads the address of a row: a host's name or number, with its port or
// without.
func rowAddress(typed string) (string, error) {
	typed = strings.TrimSpace(typed)
	if typed == "" {
		return "", fmt.Errorf("the row has no address; enter one like gnutella.example:6346")
	}
	if strings.ContainsAny(typed, "/@ \t") {
		return "", fmt.Errorf("%q is no address of a Gnutella host; enter a host and its port, like gnutella.example:6346", clean(typed, 80))
	}
	if ap, err := netip.ParseAddrPort(typed); err == nil {
		if ap.Port() == 0 {
			return "", fmt.Errorf("%q names the port 0, which no host has", clean(typed, 80))
		}
		return ap.String(), nil
	}
	if a, err := netip.ParseAddr(strings.Trim(typed, "[]")); err == nil {
		return netip.AddrPortFrom(a, defaultPort).String(), nil
	}
	host, port, found := strings.Cut(typed, ":")
	if !found {
		return typed + ":" + strconv.Itoa(defaultPort), nil
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 || host == "" || strings.Contains(port, ":") {
		return "", fmt.Errorf("%q is no address of a Gnutella host; enter a host and its port, like gnutella.example:6346", clean(typed, 80))
	}
	return host + ":" + strconv.Itoa(number), nil
}
