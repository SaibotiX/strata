// Package gopher is the strata network for Gopher, the menu-driven network of 1991.
//
// A Gopher server only lists its own menus, so Gopher is searched through Veronica-2
// servers: indexes of the titles and addresses of what many servers hold. They are the
// source rows. One question is one request to each row (veronica.go), and the answer is a
// Gopher menu (menu.go). This file holds the manifest and puts a question to every row.
package gopher

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the Gopher network.
var Plugin = sdk.Plugin{Manifest: manifest, Open: open}

const (
	// kindVeronica is the one kind of source row: a Veronica-2 server.
	kindVeronica = "veronica"
	// defaultPort is the registered Gopher port (RFC 1436).
	defaultPort = "70"
)

var manifest = sdk.Manifest{
	Contract: sdk.Contract,
	ID:       "gopher",
	Version:  "0.1.0",
	Name:     "Gopher",
	Born:     1991,
	Summary: "Menus of files and folders on small text-only servers, the network that came just " +
		"before the web; searched through Veronica-2, an index of menu titles and addresses.",
	Exposure: "The Veronica server you ask sees your internet address and the words or file name " +
		"you ask for, and so can anyone on the way: Gopher is not encrypted.",
	Search: true,
	// Gopher names no bytes: no hash, not even a size. A file can only be asked for by name.
	Locate: []string{sdk.Label},
	Sources: []sdk.SourceKind{{
		Kind:    kindVeronica,
		Name:    "Veronica server",
		Summary: "A Veronica-2 search index of Gopher menus; the one at Floodgap is public.",
		Fields: []sdk.Field{
			{Key: "host", Label: "Host", Kind: sdk.Text, Required: true,
				Help: "The name of the server, for example gopher.floodgap.com."},
			{Key: "port", Label: "Port", Kind: sdk.Number, Default: defaultPort,
				Help: "Gopher servers answer on port 70 unless they say otherwise."},
		},
		Required: true,
		Defaults: []sdk.Source{{
			ID: "floodgap", Kind: kindVeronica, Name: "Floodgap Veronica-2",
			Values: map[string]string{"host": "gopher.floodgap.com", "port": defaultPort},
		}},
	}},
	// Only the Veronica servers are contacted, never the hosts they name.
	Reach: []string{"setting:veronica.host"},
	// Veronica-2 is run by volunteers for everyone. It states no allowance for automated
	// clients, a question travels unencrypted, and an answer is a name with no bytes to
	// compare: asking in the background would cost the service and tell the ledger
	// nothing. So Gopher is asked only while the user is there. PerHour has no effect
	// while that holds; it is the ceiling should Unattended ever be switched on.
	Pace: sdk.Pace{PerHour: 6, Unattended: false},
}

// network is Gopher, switched on. It holds no connection: a Gopher server hangs up after
// every answer.
type network struct {
	sdk.Unsupported // no hand-off: a gopher locator is the address a Gopher client opens
	host            sdk.Host
}

func open(h sdk.Host) (sdk.Network, error) {
	return &network{host: h}, nil
}

// Search asks every Veronica server for the words.
func (n *network) Search(ctx context.Context, q sdk.Query, out sdk.Sink) error {
	return n.ask(ctx, q.Text, q.Limit, false, out)
}

// Locate asks every Veronica server for the file's name, which is all Gopher can be asked
// by. The copies it reported before are not re-checked: that would mean contacting the
// hosts Veronica names, which the manifest does not ask leave for.
func (n *network) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	return n.ask(ctx, f.Label, f.Limit, true, out)
}

// ask sends the words to every Veronica server and reports the matches of the first page
// each of them answers with, at most limit in all if limit is set. A sighting is what a
// menu line says and nothing else: a title, an address, a host. A server without a match
// is never said to hold nothing, because an index that lists nothing proves nothing.
// Asked about a file (aboutFile), it says that it was asked and no more (sdk.Unsure):
// the core then knows that Gopher was asked, should another server fail beside it.
func (n *network) ask(ctx context.Context, words string, limit int, aboutFile bool, out sdk.Sink) error {
	words = oneLine(words)
	if words == "" {
		return fmt.Errorf("%w: Gopher is asked by words or by a file name, and was given neither", sdk.ErrUnsupported)
	}
	reported := 0
	return n.each(ctx, out, func(row sdk.Source, addr string) error {
		menu, err := n.exchange(ctx, out, addr, searchSelector+"\t"+words)
		if err != nil {
			return err
		}
		matches, refusal := results(menu)
		sdk.Tracef(out, "< %s: lines %d, matches %d", addr, len(menu), len(matches))
		for _, it := range matches {
			if limit > 0 && reported >= limit {
				break
			}
			out.Found(sdk.Sighting{Source: row.ID, Locator: it.locator(), Title: it.display, Holder: it.host})
			reported++
		}
		if refusal != "" {
			return fmt.Errorf("%s answered with an error: %s", addr, refusal)
		}
		if aboutFile && len(matches) == 0 {
			sdk.Unsure(out, row.ID)
		}
		return nil
	})
}

// Check asks every Veronica server for the menu that lists its search, which shows that
// the server is there and is a Veronica-2 without asking it to search for anything.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	return n.each(ctx, out, func(row sdk.Source, addr string) error {
		menu, err := n.exchange(ctx, out, addr, menuSelector)
		if err != nil {
			return err
		}
		for _, it := range menu {
			if it.kind == kindSearch && it.selector == searchSelector {
				sdk.Tracef(out, "< %s: lines %d, offers its search at %s", addr, len(menu), searchSelector)
				return nil
			}
		}
		sdk.Tracef(out, "< %s: lines %d, no search at %s", addr, len(menu), searchSelector)
		return fmt.Errorf("%w: %s answers, but offers no Veronica-2 search; is it the right server?", sdk.ErrNotReady, addr)
	})
}

// each talks to every Veronica server that is switched on, one after the other: the
// example stays without goroutines, and there are few such servers. A plugin with many
// rows asks them side by side, which works built as a file too. A server that cannot be
// asked fails alone; an error is returned only when there is no server to ask, or the
// question was cut short before one was reached.
func (n *network) each(ctx context.Context, out sdk.Sink, talk func(row sdk.Source, addr string) error) error {
	rows := n.host.Settings().Of(kindVeronica)
	if len(rows) == 0 {
		return fmt.Errorf("%w: no Veronica server is switched on", sdk.ErrNotReady)
	}
	for _, row := range rows {
		if ctx.Err() != nil {
			return fmt.Errorf("asking Gopher was cut short: %w", context.Cause(ctx))
		}
		addr, err := address(row)
		if err == nil {
			err = talk(row, addr)
		}
		if err != nil {
			out.Failed(row.ID, err)
		}
	}
	return nil
}

// address returns the "host:port" of a row, or says what is wrong with what was typed.
func address(row sdk.Source) (string, error) {
	typed := strings.TrimSpace(row.Values["host"])
	host, ok := hostName(typed)
	if !ok {
		return "", fmt.Errorf("%w: the host %q is not a server name; type it like gopher.floodgap.com, without gopher:// and without a port", sdk.ErrNotReady, typed)
	}
	typed = strings.TrimSpace(row.Values["port"])
	if typed == "" {
		typed = defaultPort
	}
	port, ok := portNumber(typed)
	if !ok {
		return "", fmt.Errorf("%w: the port %q is not a number from 1 to 65535", sdk.ErrNotReady, typed)
	}
	return host + ":" + strconv.Itoa(port), nil
}

// oneLine makes words safe to send. A Gopher request is one line with its parts set apart
// by tabs, so a tab or a line break that someone typed, or that a file name carries, must
// not reach it: every control character becomes a blank, and runs of blanks one space.
func oneLine(words string) string {
	words = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(words, " "))
	return strings.Join(strings.Fields(words), " ")
}
