package nostr

// The relay information document (NIP-11): what a relay says about itself, "a JSON document
// over HTTP, on the same URI as the relay's websocket", asked for with the Accept field
// "application/nostr+json".
//
// strata reads one thing from it for certain: whether the relay can be asked by words.
// NIP-50: "Clients SHOULD use the supported_nips field to learn if a relay supports search
// filter." A relay that does not know NIP-50 may ignore the words and hand out its
// newest file events, hits that are none. So a relay is asked by words only if
// this document lists 50, and a relay without a readable document is not asked by words.

import (
	"context"
	"encoding/json"
	"io"
	"strconv"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// aboutLimit is the most read of an information document; such documents typically have a
// few hundred bytes to two thousand.
const aboutLimit = 256 << 10

// about is what a relay's information document says, as far as strata acts on it.
type about struct {
	searches bool // it lists NIP-50
}

// information fetches and reads a relay's information document, tracing what it means for
// strata. An error means the relay could not be reached; a relay that answers without a
// readable document has said nothing, which is no error.
func (n *network) information(ctx context.Context, out sdk.Sink, r relay) (about, error) {
	if wait := n.paused(out, r.host); wait > 0 {
		return about{}, sdk.Busy(wait, "%s asked to be left alone for another %s", r.host, wait)
	}
	sdk.Tracef(out, "> GET %s (what the relay says about itself, NIP-11)", r.about)
	res, err := n.host.Fetch(ctx, sdk.Request{
		URL:    r.about,
		Header: map[string]string{"Accept": "application/nostr+json"},
		// A relay that sends this question elsewhere has not answered it, and elsewhere
		// is nobody strata may ask.
		NoRedirect: true,
	})
	if err != nil {
		sdk.Tracef(out, "< %s: no answer (%v)", r.host, err)
		return about{}, err
	}
	defer res.Body.Close()
	unsaid := func(why string) (about, error) {
		sdk.Tracef(out, "< %s: %s. strata cannot tell whether it can be asked by words, and does not ask it so.", r.host, why)
		return about{}, nil
	}
	if res.Status != 200 {
		return unsaid("no information document (status " + strconv.Itoa(res.Status) + ")")
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, aboutLimit+1))
	if err != nil || len(raw) > aboutLimit {
		return unsaid("its information document could not be read to the end")
	}
	// Only the list of NIPs is read. It is taken as numbers or as numbers in quotes; a
	// document without the list (or with null) says nothing.
	var doc struct {
		Supported []json.RawMessage `json:"supported_nips"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return unsaid("its information document is not the JSON that NIP-11 describes")
	}
	var a about
	for _, nip := range doc.Supported {
		if strings.Trim(string(nip), `"`) == "50" {
			a.searches = true
		}
	}
	if a.searches {
		sdk.Tracef(out, "< %s: it says it can be asked by words (NIP-50)", r.host)
	} else {
		sdk.Tracef(out, "< %s: it does not say it can be asked by words (no NIP-50 in its list): strata asks it by a file's SHA-256 only, "+
			"because a relay that cannot search hands out any file events it has.", r.host)
	}
	return a, nil
}
