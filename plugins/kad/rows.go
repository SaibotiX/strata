package kad

// The rows: ways into the table of nodes, for a strata that keeps no node that answers.
// A list is the web address of a nodes.dat; a node is one node the user knows, which is
// asked for nodes to start from. Neither is a source of copies: what Kad says of a file
// is the same whichever way in was used.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

const (
	listKind     = "list"
	urlField     = "url"
	nodeKind     = "node"
	addressField = "address"

	// listPatience bounds the fetch of one list, from the connection to its last byte.
	listPatience = 10 * time.Second
	// listsAtOnce is how many lists are fetched side by side.
	listsAtOnce = 4
	// shortRest is how long a web server is left alone that said "too many requests"
	// and named no time.
	shortRest = 15 * time.Minute
)

// listRow is a row whose web address was accepted.
type listRow struct {
	row  sdk.Source
	url  string // what is fetched; it may hold a token, and is never shown
	host string // what people read: the host, and the port if the address has one
}

// nodeRow is a row whose address was accepted: "host:port", as it is written to and
// shown. addr is the same as a number where the user typed one; a name is looked up by
// the host, and the row's node is then known by the address its answer comes from.
type nodeRow struct {
	row  sdk.Source
	to   string
	addr netip.AddrPort
}

func newListRow(row sdk.Source) (listRow, error) {
	typed := strings.TrimSpace(row.Values[urlField])
	const how = "type the web address of a nodes.dat, like https://example.org/nodes.dat"
	if typed == "" {
		return listRow{}, errors.New("the list has no address; " + how)
	}
	u, err := url.Parse(typed)
	if err != nil || len(typed) > 2000 || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return listRow{}, errors.New("the list's address is no web address; " + how)
	}
	if u.User != nil {
		return listRow{}, errors.New("the list's address holds a login, which strata does not send; " + how)
	}
	return listRow{row: row, url: typed, host: strings.ToLower(u.Host)}, nil
}

// newNodeRow reads the address of a node: an IPv4 address or a name, and the UDP port.
// Kad knows a node by a number and writes numbers into every list; eMule takes a name
// for a node to start from and looks it up, and so does this. Kad has no IPv6.
func newNodeRow(row sdk.Source) (nodeRow, error) {
	typed := strings.ToLower(strings.TrimSpace(row.Values[addressField]))
	const how = "type its address and its UDP port for Kad, like 203.0.113.5:4672 or node.example:4672"
	if typed == "" {
		return nodeRow{}, errors.New("the node has no address; " + how)
	}
	if addr, err := netip.ParseAddrPort(typed); err == nil {
		if !addr.Addr().Is4() || addr.Port() == 0 {
			return nodeRow{}, errors.New("the node's address is no IPv4 address with a port (Kad has no IPv6); " + how)
		}
		return nodeRow{row: row, to: addr.String(), addr: addr}, nil
	}
	name, port, found := strings.Cut(typed, ":")
	if n, err := strconv.ParseUint(port, 10, 16); !found || err != nil || n == 0 || !hostName(name) {
		return nodeRow{}, errors.New("the node's address is not a host with a port; " + how)
	}
	return nodeRow{row: row, to: typed}, nil
}

// hostName says whether text can be the name of a host: labels of letters, digits and
// hyphens with dots between them, and not a number written wrongly.
func hostName(text string) bool {
	if len(text) == 0 || len(text) > 253 {
		return false
	}
	letters := false
	for _, label := range strings.Split(text, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			switch {
			case c >= 'a' && c <= 'z', c == '-':
				letters = true
			case c >= '0' && c <= '9':
			default:
				return false
			}
		}
	}
	return letters
}

// rows reads the rows that are switched on, and reports those that cannot be asked.
func (n *network) rows(out sdk.Sink) (lists []listRow, nodes []nodeRow, any bool) {
	settings := n.host.Settings()
	for _, row := range settings.Of(listKind) {
		any = true
		l, err := newListRow(row)
		if err != nil {
			out.Failed(row.ID, fmt.Errorf("%w: %v", sdk.ErrNotReady, err))
			continue
		}
		lists = append(lists, l)
	}
	for _, row := range settings.Of(nodeKind) {
		any = true
		nd, err := newNodeRow(row)
		if err != nil {
			out.Failed(row.ID, fmt.Errorf("%w: %v", sdk.ErrNotReady, err))
			continue
		}
		nodes = append(nodes, nd)
	}
	return lists, nodes, any
}

// fetched is one list as its web server gave it, or why it gave none.
type fetched struct {
	row  listRow
	list list
	err  error
	// since says, where another call took the turn at this list, how long ago: it may be
	// fetching at this very moment.
	since time.Duration
	// said is what the fetch adds to the conversation, shown once it is over.
	said []string
}

// fetchLists begins to read every list and returns at once: the nodes of rows are asked
// meanwhile. Whether a list is fetched is decided here, in the order of the rows; each
// fetch then runs on a goroutine of the plugin's own, a few side by side, which turns a
// fault into the failure of its row. What fetchLists returns waits for them and gives
// the lists, each with its lines of the conversation; admitted is how many are fetched.
func (n *network) fetchLists(ctx context.Context, out sdk.Sink, rows []listRow, pressed, unread bool) (wait func() []fetched, admitted int) {
	got := make([]fetched, len(rows))
	var asking sync.WaitGroup
	side := make(chan struct{}, listsAtOnce)
	for i, row := range rows {
		got[i].row = row
		if got[i].since, got[i].err = n.admit(out, row, pressed, unread); got[i].err != nil {
			continue
		}
		admitted++
		asking.Go(func() {
			defer func() {
				if fault := recover(); fault != nil {
					got[i].err = fmt.Errorf("the kad plugin broke while reading the list (%v): a fault in the plugin, not in the list", fault)
				}
			}()
			side <- struct{}{}
			defer func() { <-side }()
			got[i].list, got[i].err = n.fetchList(ctx, row, func(format string, args ...any) {
				got[i].said = append(got[i].said, fmt.Sprintf(format, args...))
			})
		})
	}
	return func() []fetched {
		asking.Wait()
		for _, g := range got {
			for _, line := range g.said {
				sdk.Tracef(out, "%s", line)
			}
		}
		return got
	}, admitted
}

// elsewhere says to a failure what the user can do where a list's site has gone or
// changed: a list is one site of somebody strata cannot vouch for.
//
// Every sentence reported for a row names the row inside it and never begins with its
// address ("the list at …", "the node at …"): both faces print the row's name before it,
// and the core quotes it alone where a network could not ask every source.
const elsewhere = "if its site has stopped or moved the list, add the web address of another list of nodes, or a node you know"

// admit says whether a list is fetched now. It is the one place that is decided, for a
// question and for "Test it": a web server that asked to be left alone is not contacted
// before the time it named by either; and a question fetches a list once a day at most
// (listEvery), where "Test it" (pressed) fetches at every press. since is how long ago
// another call took the turn, where one did. unread says the store was found unreadable
// and that was said: it is not said again for each word.
func (n *network) admit(out sdk.Sink, row listRow, pressed, unread bool) (since time.Duration, err error) {
	wait, err := sdk.Resting(n.host, askQuiet+" "+row.host)
	if err != nil && !unread {
		sdk.Tracef(out, "What strata kept of the wish of %s for quiet cannot be read (%v): it asks as if for the first time.", row.host, err)
	}
	if wait > 0 {
		sdk.Tracef(out, "%s is not asked: it wanted to be left alone, for another %s.", row.host, wait)
		return 0, sdk.Busy(wait, "the server of the list at %s asked to be left alone for another %s", row.host, wait)
	}
	// The turn is taken before the fetch, so that a call which breaks off has used it. A
	// press takes it too, and is never kept from the list by it.
	wait, err = sdk.Turn(n.host, askList+" "+row.host, listEvery)
	if err != nil && !unread {
		sdk.Tracef(out, "strata cannot keep when it fetched the list at %s (%v): it fetches as if for the first time.", row.host, err)
	}
	if wait > 0 && !pressed {
		sdk.Tracef(out, "The list at %s is not fetched: a list is fetched once a day at most, and this one was. Its site is left alone for another %s.", row.host, wait)
		return listEvery - wait, sdk.Paced("the list at %s was fetched less than a day ago and is not fetched again for another %s; "+
			"\"Test it\" fetches it now", row.host, wait)
	}
	sdk.Tracef(out, "> GET the list of nodes at %s", row.host)
	return 0, nil
}

// fetchList fetches and reads one nodes.dat that admit let through. say takes its lines
// of the conversation.
func (n *network) fetchList(ctx context.Context, row listRow, say func(format string, args ...any)) (list, error) {
	res, err := n.host.Fetch(ctx, sdk.Request{URL: row.url, Patience: listPatience})
	if err != nil {
		err = row.hide(err)
		say("< %s: no answer (%v)", row.host, err)
		return list{}, fmt.Errorf("the list at %s could not be fetched: %w; %s", row.host, err, elsewhere)
	}
	defer res.Body.Close()
	switch {
	case res.Status == 429 || (res.Status == 503 && res.Header.Get("Retry-After") != ""):
		wait := retryAfter(res.Header, n.host.Now())
		said := fmt.Sprintf("for %s", wait)
		if wait == 0 {
			wait, said = shortRest, "for a while"
		}
		say("< %s: %d, it wants to be left alone %s", row.host, res.Status, said)
		if err := sdk.Rest(n.host, askQuiet+" "+row.host, wait); err != nil {
			say("strata could not keep the wish of %s for quiet for the next time (%v).", row.host, err)
		}
		return list{}, sdk.Busy(wait, "the server of the list at %s answered %d and wants to be left alone %s", row.host, res.Status, said)
	case res.Status >= 500:
		say("< %s: %d", row.host, res.Status)
		return list{}, fmt.Errorf("%w: the server of the list at %s answered %d: it fails; %s", sdk.ErrUnreachable, row.host, res.Status, elsewhere)
	case res.Status != 200:
		say("< %s: %d", row.host, res.Status)
		return list{}, fmt.Errorf("%w: the server of the list at %s answered %d where a nodes.dat was asked for: no list lies at this address; %s",
			sdk.ErrNotReady, row.host, res.Status, elsewhere)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxList+1))
	switch {
	case err != nil:
		say("< %s: 200, but the list broke off", row.host)
		return list{}, fmt.Errorf("%w: the list at %s broke off while it was fetched", sdk.ErrUnreachable, row.host)
	case len(body) > maxList:
		say("< %s: 200, but more than a nodes.dat holds", row.host)
		return list{}, fmt.Errorf("%w: the server of the list at %s sent more than the %d KiB a nodes.dat holds at most: what lies at this address is no list of nodes; %s",
			sdk.ErrNotReady, row.host, maxList>>10, elsewhere)
	}
	l, err := readList(body)
	if err != nil {
		say("< %s: 200, but no nodes.dat strata can read", row.host)
		return list{}, fmt.Errorf("%w: what the server of the list at %s sent cannot be read: %v; %s", sdk.ErrNotReady, row.host, err, elsewhere)
	}
	kind := ""
	if l.doors {
		kind = ", a bootstrap edition"
	}
	say("< %s: a nodes.dat of version %d%s: %s", row.host, l.version, kind, l.count())
	if len(l.nodes) == 0 {
		return list{}, fmt.Errorf("%w: the list at %s names no node strata can ask; %s", sdk.ErrNotReady, row.host, elsewhere)
	}
	return l, nil
}

// count says for the trace how many nodes a list names.
func (l list) count() string {
	said := plural(len(l.nodes), "node", "nodes")
	if l.skipped > 0 {
		said += fmt.Sprintf(", and %d more that cannot be asked (too old a Kad, or no address of anybody's)", l.skipped)
	}
	return said
}

// hide returns err without the list's address in its text, which may hold a token, and
// with the same class.
func (r listRow) hide(err error) error {
	text := strings.ReplaceAll(err.Error(), r.url, r.host)
	if text == err.Error() {
		return err
	}
	return &discreet{text: text, err: err}
}

// discreet is an error whose text had an address removed.
type discreet struct {
	text string
	err  error
}

func (e *discreet) Error() string { return e.text }
func (e *discreet) Unwrap() error { return e.err }

// retryAfter reads how long a busy server wants to be left alone: Retry-After as seconds
// or as a date (RFC 9110 section 10.2.3). 0 means it did not say. sdk.Rest bounds it.
func retryAfter(h sdk.Header, now time.Time) time.Duration {
	field := strings.TrimSpace(h.Get("Retry-After"))
	var wait time.Duration
	if delta, err := strconv.ParseInt(field, 10, 64); err == nil {
		wait = time.Duration(min(max(delta, 0), int64(sdk.QuietLimit/time.Second))) * time.Second
	} else if at, err := time.Parse(time.RFC1123, field); err == nil {
		wait = at.Sub(now)
	}
	return min(max(wait, 0), sdk.QuietLimit).Truncate(time.Second)
}

// plural writes a count with its noun.
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
