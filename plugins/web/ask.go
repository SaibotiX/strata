package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// ask is one source row being asked during one operation: what every kind needs to put a
// request to its service and to report what came back.
type ask struct {
	net *network
	out sdk.Sink
	row sdk.Source
	// known holds the copies this row reported in earlier surveys, by locator.
	known map[string]sdk.Sighting
	// settled holds the locators this operation has reported as found or gone.
	settled map[string]bool
	// quiet says the row answered the question by hash without a copy and without a "no".
	quiet bool
}

func (n *network) ask(out sdk.Sink, row sdk.Source, known []sdk.Sighting) *ask {
	a := &ask{net: n, out: out, row: row, known: map[string]sdk.Sighting{}, settled: map[string]bool{}}
	for _, k := range known {
		a.known[k.Locator] = k
	}
	return a
}

// name is what people call the row.
func (a *ask) name() string {
	if a.row.Name != "" {
		return a.row.Name
	}
	return a.row.ID
}

func (a *ask) tracef(format string, args ...any) { sdk.Tracef(a.out, format, args...) }

// found reports a copy this row holds or points to.
func (a *ask) found(s sdk.Sighting) {
	s.Source = a.row.ID
	a.settled[s.Locator] = true
	a.out.Found(s)
}

// gone reports that a copy this row showed before is no longer there. It does nothing for
// a locator strata did not know: only a known copy can be gone.
func (a *ask) gone(locator string) {
	if _, known := a.known[locator]; known {
		a.settled[locator] = true
		a.out.Gone(a.row.ID, locator)
	}
}

// nothing reports that the row was asked properly and holds no copy.
func (a *ask) nothing() { a.out.Nothing(a.row.ID) }

// unsure notes that the row was asked properly and showed no copy, where its answer is no
// proof that it holds none. Locate reports it (sdk.Unsure) once the copies the row showed
// before were asked about, unless one of them was found or is gone: the row then said
// that it was asked by that. A copy that could not be asked about does not take it back.
func (a *ask) unsure() { a.quiet = true }

// confirm asks the holder of a copy that an index lists whether the copy is there, and
// reports it with what index and holder said together. An index can be stale, and only the
// holder knows the size. It says whether the copy was there.
func (a *ask) confirm(ctx context.Context, listed sdk.Sighting) (bool, error) {
	seen, err := a.net.probe(ctx, a.out, listed.Locator, memo{})
	if err != nil {
		return false, err
	}
	if seen.gone {
		a.gone(listed.Locator)
		return false, nil
	}
	found := seen.sighting(listed.Locator, listed.Title)
	for _, name := range listed.Names {
		if !slices.Contains(found.Names, name) {
			found.Names = append(found.Names, name)
		}
	}
	if listed.Proof != "" {
		found.Proof = listed.Proof
	}
	if found.Size == 0 {
		found.Size = listed.Size
	}
	if !listed.Born.IsZero() && (found.Born.IsZero() || listed.Born.Before(found.Born)) {
		found.Born = listed.Born
	}
	a.found(found)
	return true, nil
}

// reply is a source's answer to one request to its API.
type reply struct {
	status int
	host   string
	header sdk.Header
	body   []byte // read only when the status is 200
}

const (
	// maxAnswer is the most of one API answer that is read. Answers are lists of a few
	// dozen records; anything larger is a mistake or an attack.
	maxAnswer = 4 << 20
	// maxAddress is the longest address an index may give for a copy.
	maxAddress = 2048
)

// get puts one GET to the row's API. shown is what the trace says was asked: the target
// itself where the plugin built it, and what address returns for one the user typed.
func (a *ask) get(ctx context.Context, target, shown string, header map[string]string) (*reply, error) {
	res, err := a.net.fetch(ctx, a.out, shown, sdk.Request{URL: target, Header: header})
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	r := &reply{status: res.Status, host: hostOf(res.URL), header: res.Header}
	if res.Status != 200 {
		return r, nil
	}
	r.body, err = io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		a.tracef("< %s: 200, but the answer broke off", r.host)
		return nil, fmt.Errorf("the answer of %s broke off: %w", r.host, err)
	}
	if len(r.body) > maxAnswer {
		a.tracef("< %s: 200, but the answer is larger than strata reads", r.host)
		return nil, fmt.Errorf("%s answered more than the %d MiB strata reads", r.host, maxAnswer>>20)
	}
	return r, nil
}

// decode reads a JSON answer into v.
func (a *ask) decode(r *reply, v any) error {
	if err := json.Unmarshal(r.body, v); err != nil {
		a.tracef("< %s: 200, but not the JSON this source answers with", r.host)
		return unreadable(r.host, r.body)
	}
	return nil
}

// unreadable is the error for an answer that is not what the source's API documents.
func unreadable(host string, body []byte) error {
	if strings.HasPrefix(strings.TrimSpace(string(body[:min(len(body), 64)])), "<") {
		return fmt.Errorf("%s answered with a web page instead of data: it may want a browser, or the address is not its API", host)
	}
	return fmt.Errorf("%s answered something strata cannot read: its API may have changed", host)
}

// refused turns an answer that is neither a yes nor a no into the error to report.
func (a *ask) refused(r *reply) error {
	return a.net.refusal(a.out, r.host, r.status, r.header)
}
