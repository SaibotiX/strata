package ipfs

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// Pinata is a pinning service: it keeps IPFS content for the accounts of its customers and
// offers it to the network. An account lists its files, and the list can be asked for one
// content id (docs.pinata.cloud, "List Files"):
//
//	GET https://api.pinata.cloud/v3/files/public?cid=<id>&order=ASC&limit=1
//	    Authorization: Bearer <the JWT of an API key>
//	200  {"data":{"files":[{"cid":"..","name":"..","size":3000609,"created_at":".."}],..}}
//	200  {"data":{"files":[],..}}   the account keeps no file under this id
//	401  {"error":"not authenticated"}   the key is not accepted, or may not read files
//
// The list is the holder's own record of what it keeps for the account: a word about the
// file, where a router and a gateway answer for its first block.
// "public" are the files Pinata puts on IPFS; what an account keeps privately there is
// not on the network and is not asked about.
//
// The list matches an id only in the exact text it was added under: another spelling of
// the same id is another id there. So an id that has two spellings (Qm… and base32) is
// asked about in both, one request each.
//
// Pinata answers 401 alike for a missing, revoked or insufficient key, and does not tell
// them apart.
//
// Pinata documents a limit of 60 requests a minute ("Limits").
var pinataKind = sdk.SourceKind{
	Kind: "pinata",
	Name: "Pinata account",
	Summary: "An account at Pinata, a service that keeps files on IPFS for its customers. strata asks the account's " +
		"list of files whether one has a content id of your file: Pinata's own word that it keeps the file for " +
		"you, all of it and not only its first block. A file Pinata keeps privately is not on IPFS and is not " +
		"asked about. An account that is on is also asked in the background.",
	Fields: []sdk.Field{{
		Key: pinataKey, Label: "API key (JWT)", Kind: sdk.Secret, Required: true,
		Help: "The long text Pinata shows as JWT when you create an API key in your account. A key that may only read files is enough.",
	}},
}

const (
	pinataKey = "key"
	// pinataHost is the one host an account is asked at; the manifest's Reach names it.
	pinataHost = "api.pinata.cloud"
	// pinataHolder is who holds a copy an account lists, for people.
	pinataHolder = "Pinata"
)

// account is one row of the kind: where the list of its files on IPFS is asked, and with
// which key.
type account struct {
	list endpoint
	key  string
}

// accountOf reads an account row. Every account is asked at the one host of Pinata, so
// the name its lines in the conversation and its pause go by is the host with the row's
// name: two accounts stay two, and a pause Pinata asks of one rests that one.
func accountOf(row sdk.Source) (account, error) {
	key := strings.TrimSpace(row.Values[pinataKey])
	if key == "" || strings.ContainsAny(key, "\r\n") {
		return account{}, fmt.Errorf("%w: the row has no API key", sdk.ErrNotReady)
	}
	list := endpoint{base: &url.URL{Scheme: "https", Host: pinataHost, Path: "/v3/files/public"}}.described()
	list.host = pinataHost + " (" + name(row) + ")"
	return account{list: list, key: key}, nil
}

// kept is what an account's list says about one content id.
type kept struct {
	yes   bool
	since time.Time // when the account got the file, as Pinata says; zero when it did not say
	name  string    // what the account calls the file
	size  int64     // of the stored blocks together; 0 when Pinata did not say
}

// spellings returns the texts an account's list may know a content id by: version 1 in
// base32, and the old form Qm… where the id has one (a node hashed with SHA-256).
func spellings(id cid) []string {
	texts := []string{id.String()}
	if id.codec == codecDagPB && id.hash == hashSHA256 {
		texts = append(texts, toDigits(id.multihash(), base58Digits))
	}
	return texts
}

// keeps asks an account whether it keeps a file under a content id, in every spelling the
// id has until one is found.
func (n *network) keeps(ctx context.Context, out sdk.Sink, a account, id cid) (kept, error) {
	for _, text := range spellings(id) {
		answer, err := n.listed(ctx, out, a, id, text)
		if err != nil || answer.yes {
			return answer, err
		}
	}
	return kept{}, nil
}

// listed asks an account's list for the files under one spelling of a content id.
func (n *network) listed(ctx context.Context, out sdk.Sink, a account, id cid, text string) (kept, error) {
	e := a.list
	target, shown := e.under("", url.Values{"cid": {text}, "order": {"ASC"}, "limit": {"1"}})
	r, err := n.send(ctx, out, e, "GET", target, shown, map[string]string{"Accept": "application/json", "Authorization": "Bearer " + a.key})
	if err != nil {
		return kept{}, err
	}
	switch r.status {
	case 200:
	case 401:
		// One answer for two faults (see the top of this file), so the words name both.
		sdk.Tracef(out, "< %s: 401, it does not accept the key for the list of files", e.host)
		return kept{}, fmt.Errorf("%w: Pinata does not accept the API key of this row for the account's list of files; it wants the "+
			"text shown as JWT when a key is created, of a key that may read files", sdk.ErrAuth)
	default:
		return kept{}, n.refusal(out, e, r)
	}
	var list struct {
		Data *struct {
			Files *[]struct {
				CID     string `json:"cid"`
				Name    string `json:"name"`
				Size    int64  `json:"size"`
				Created string `json:"created_at"`
			} `json:"files"`
		} `json:"data"`
	}
	if json.Unmarshal(r.body, &list) != nil || list.Data == nil || list.Data.Files == nil {
		sdk.Tracef(out, "< %s: 200, but not the list of files Pinata answers with", e.host)
		return kept{}, fmt.Errorf("%s answered something strata cannot read where the list of the account's files should be", e.host)
	}
	files := *list.Data.Files
	if len(files) == 0 {
		if len(spellings(id)) > 1 {
			// Not "under this id": the other spelling of the same id may be listed.
			sdk.Tracef(out, "< %s: 200, the account lists no file under this spelling", e.host)
		} else {
			sdk.Tracef(out, "< %s: 200, the account keeps no file under this id", e.host)
		}
		return kept{}, nil
	}
	// The list was asked for one id. A file under any other is no answer to that: nothing
	// it says is taken for the file that was asked about.
	if listed, err := parseCID(files[0].CID); err != nil || listed.String() != id.String() {
		sdk.Tracef(out, "< %s: 200, but with a file under another id than the one asked for", e.host)
		return kept{}, fmt.Errorf("%s listed a file under another content id than the one it was asked for: strata takes nothing from such an answer", e.host)
	}
	answer := kept{yes: true, name: files[0].Name, size: max(files[0].Size, 0)}
	if since, err := time.Parse(time.RFC3339, files[0].Created); err == nil {
		answer.since = since
		sdk.Tracef(out, "< %s: 200, the account keeps it, since %s", e.host, since.UTC().Format("2 January 2006"))
	} else {
		sdk.Tracef(out, "< %s: 200, the account keeps it", e.host)
	}
	return answer, nil
}

// askPinata puts every question to one account: a request for each spelling of each
// content id, which answers for every path below the id, because what an account keeps it
// keeps whole. It returns an error when the account could not be asked.
func (n *network) askPinata(ctx context.Context, out sdk.Sink, row sdk.Source, questions []question) error {
	a, err := accountOf(row)
	if err != nil {
		return err
	}
	groups := byID(questions)
	if slices.ContainsFunc(groups, func(same []question) bool { return len(spellings(same[0].id)) > 1 }) {
		sdk.Tracef(out, "Pinata's list knows a content id only in the spelling it was added under. An id that also has the "+
			"old spelling (Qm…) is asked about in both, until one is listed.")
	}
	asked, found := 0, 0
	gone := false // whether a copy it showed before was reported gone
	for _, same := range groups {
		id := same[0].id
		asked++
		answer, err := n.keeps(ctx, out, a, id)
		if err != nil {
			return err
		}
		if answer.yes {
			found++
		}
		for _, q := range same {
			switch {
			case answer.yes:
				s := q.sighting(row.ID)
				s.Holder, s.Copies, s.Born = pinataHolder, 1, answer.since
				if q.path == "" {
					s.Title = answer.name
					if id.codec == codecRaw {
						s.Size = answer.size // a raw block is the content itself
					}
				}
				out.Found(s)
			case q.known != nil:
				// The account that listed the file lists it no longer: its own word ends its copy.
				out.Gone(row.ID, q.locator())
				gone = true
			}
		}
	}
	switch {
	case found > 0:
		sdk.Tracef(out, "%s lists %d %s among the files of the account. That is Pinata's own record of what it keeps "+
			"for you: its word about the whole file, where a router and a gateway answer for the first block.",
			name(row), found, plural(found, "content id", "content ids"))
	case asked > 0:
		// Not "holds no copy" (Sink.Nothing): the same bytes have other ids than these.
		sdk.Tracef(out, "%s %s. It may still keep the file under another: the same bytes get another id with every other "+
			"way of cutting them into blocks.", name(row), plural(asked, "keeps no file under the one content id it was asked about",
			fmt.Sprintf("keeps no file under any of the %d content ids it was asked about", asked)))
		if !gone {
			sdk.Unsure(out, row.ID) // asked, and neither a copy nor a "no" about the file
		}
	}
	return nil
}

// checkPinata asks an account's list for a content id nothing can have: that shows that
// the key is accepted and tells Pinata nothing.
func (n *network) checkPinata(ctx context.Context, out sdk.Sink, row sdk.Source) error {
	a, err := accountOf(row)
	if err != nil {
		return err
	}
	answer, err := n.keeps(ctx, out, a, nobodys)
	if err != nil {
		return err
	}
	if answer.yes {
		return fmt.Errorf("%s lists a file under a content id that nothing can have: it does not answer as Pinata does", pinataHost)
	}
	sdk.Tracef(out, "%s answers: Pinata accepts the key.", name(row))
	return nil
}
