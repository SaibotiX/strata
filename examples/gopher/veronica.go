package gopher

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// What this plugin knows about a Veronica-2 server.
const (
	// searchSelector is the search item; menuSelector is the menu that lists it.
	searchSelector = "/v2/vs"
	menuSelector   = "/v2"
	// patience is how long one server has for one answer. Veronica-2 can take several
	// seconds for a search, silent while it searches; the core gives the whole network 45,
	// which leaves a second server a quarter of a minute.
	patience = 30 * time.Second
	// maxAnswer and maxLine bound what is read from a server, far above a page of results;
	// the RFC keeps a menu line far below 1 KiB.
	maxAnswer = 64 << 10
	maxLine   = 4 << 10
)

// exchange holds one Gopher conversation and traces it: it sends request as one line and
// returns the menu the server answers with, a zero item for every line that could not be
// read. The menu ends at a line with a lone period or, as Veronica-2 ends its results,
// when the server hangs up; a line the server did not finish is dropped.
func (n *network) exchange(ctx context.Context, out sdk.Sink, addr, request string) ([]item, error) {
	sdk.Tracef(out, "> %s: %s", addr, request)
	conn, err := n.host.Dial(ctx, addr, sdk.Security{Mode: sdk.Plain})
	if err != nil {
		return nil, err // the host says whom it could not reach and why
	}
	defer conn.Close()
	// stopped ends a conversation that had begun. Whether the deadline passed or the
	// connection broke, the server stopped answering. The cause goes to the trace: its
	// wording is the host's, and a WebAssembly plugin cannot tell one cause from another.
	stopped := func(cause error) ([]item, error) {
		sdk.Tracef(out, "< %s: no answer (%v)", addr, cause)
		return nil, fmt.Errorf("%w: %s stopped answering", sdk.ErrUnreachable, addr)
	}
	if err := conn.SetDeadline(n.host.Now().Add(patience)); err != nil {
		return stopped(err)
	}
	if _, err := io.WriteString(conn, request+"\r\n"); err != nil {
		return stopped(err)
	}
	limited := &io.LimitedReader{R: conn, N: maxAnswer + 1}
	lines := bufio.NewReaderSize(limited, maxLine)
	var menu []item
	readable := false
	for {
		raw, err := lines.ReadSlice('\n')
		line := bytes.TrimRight(raw, "\r\n")
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			return nil, fmt.Errorf("%s sent a line longer than the %d KiB strata reads", addr, maxLine>>10)
		case errors.Is(err, io.EOF) && limited.N <= 0:
			return nil, fmt.Errorf("%s answered more than the %d KiB strata reads", addr, maxAnswer>>10)
		case errors.Is(err, io.EOF), err == nil && string(line) == ".":
			if !readable {
				return nil, fmt.Errorf("%s did not answer with a Gopher menu", addr)
			}
			return menu, nil
		case err != nil:
			return stopped(err)
		}
		it, ok := parseItem(line)
		readable = readable || ok
		menu = append(menu, it)
	}
}

// results reads the answer to a search: the matches, and what the server said if it
// answered with an error line. Veronica-2 frames a page of matches with links of its own
// (its root menu, its help, the next page) and follows every match, and nothing else, with
// an information line that spells out the address of the match. That line is what tells a
// match from the frame.
func results(menu []item) (matches []item, refusal string) {
	for i, it := range menu {
		spelled := i+1 < len(menu) && menu[i+1].kind == kindInfo &&
			strings.HasPrefix(menu[i+1].display, "gopher://")
		switch {
		case it.kind == 0 || it.kind == kindInfo: // unreadable, or text that leads nowhere
		case it.kind == kindError:
			if !spelled && refusal == "" {
				refusal = it.display
			}
		case spelled:
			matches = append(matches, it)
		}
	}
	return matches, refusal
}
