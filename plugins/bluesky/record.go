package bluesky

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/SaibotiX/strata/sdk"
)

// A link the user gives is the address of one record, a post for example:
//
//	at://<account: DID or handle>/<collection>/<record key>
//
// A record names the blobs that belong to it, each by its CID. So the link is checked in
// two steps: the account's server is asked for the record
// (com.atproto.repo.getRecord), and if the record names the blob with the file's CID, the
// server is asked whether the account has that blob (blob.go). A record can name a blob
// the server no longer has.

// maxLink is the longest link, locator or address that is read at all.
const maxLink = 2048

// recordLink is an at: link to one record.
type recordLink struct {
	account    ref
	collection string
	key        string
}

// readLink reads an at: link to a record. The error says to a person why it was not taken.
func readLink(link string) (recordLink, error) {
	const scheme = "at://"
	if len(link) > maxLink {
		return recordLink{}, errors.New("it is longer than any such link")
	}
	if len(link) < len(scheme) || !strings.EqualFold(link[:len(scheme)], scheme) {
		return recordLink{}, errors.New("it is not of the form at://account/collection/key")
	}
	rest := link[len(scheme):]
	if strings.ContainsAny(rest, "?#") {
		return recordLink{}, errors.New("it has a part behind ? or #, which no link to a record has")
	}
	parts := strings.Split(rest, "/")
	if strings.HasPrefix(parts[0], "@") {
		return recordLink{}, errors.New("an account stands in a link without the @")
	}
	account, err := readAccount(parts[0])
	if err != nil {
		return recordLink{}, fmt.Errorf("its account cannot be read: %v", err)
	}
	if len(parts) < 3 {
		return recordLink{}, errors.New("it names an account, not one record (a post, for example): to ask an account for the " +
			"file wherever it lies there, add the account under Networks")
	}
	if len(parts) > 3 || !isCollection(parts[1]) || !isRecordKey(parts[2]) {
		return recordLink{}, errors.New("what follows its account is not the collection and the key of a record")
	}
	return recordLink{account: account, collection: parts[1], key: parts[2]}, nil
}

// isCollection reports whether text is written as the name of a collection is (an NSID):
// at least three parts, separated by periods, of letters, digits and hyphens.
func isCollection(text string) bool {
	if len(text) > 317 || strings.Count(text, ".") < 2 {
		return false
	}
	for part := range strings.SplitSeq(text, ".") {
		if part == "" || len(part) > 63 || strings.Trim(part, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" {
			return false
		}
	}
	return true
}

// isRecordKey reports whether text is written as a record's key is.
func isRecordKey(text string) bool {
	return text != "" && len(text) <= 512 && text != "." && text != ".." &&
		strings.Trim(text, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:~") == ""
}

// shownLink renders a link for a failure, which has no other way to say which link it is
// about: on one line and no longer than a line takes.
func shownLink(link string) string { return clean(link, 120) }

// record is what a record says that strata needs.
type record struct {
	blobs   map[string]int64 // by CID, the size stated for each blob named by a CID strata can compare; 0 for none
	others  int              // blobs named in a way strata has no name of the file for
	created time.Time        // the record's own date, its author's claim; zero when it gives none
}

const getRecord = "com.atproto.repo.getRecord"

// recordAnswer is a server's answer about a record.
type recordAnswer struct {
	record  record
	missing bool  // the server says there is no such record
	refused error // any other answer: the account's state decides what it means
}

// recordOnce asks for one record once in a call: two links can name the same record, by
// the account's id and by its handle.
func (s *survey) recordOnce(a account, l recordLink) (recordAnswer, error) {
	return s.records.get(a.server+" "+a.did+" "+l.collection+" "+l.key, func() (recordAnswer, error) { return s.askRecord(a, l) })
}

// askRecord asks an account's server for a record.
func (s *survey) askRecord(a account, l recordLink) (recordAnswer, error) {
	r, err := s.send(request{method: "GET", host: a.server,
		url:  a.xrpc(getRecord, "repo="+a.did+"&collection="+l.collection+"&rkey="+l.key),
		read: func(status int) bool { return status == 200 || status >= 400 }, limit: maxRecord})
	if err != nil {
		return recordAnswer{}, err
	}
	if r.status != 200 {
		if e := errorOf(r); e.Name == "RecordNotFound" {
			sdk.Tracef(s.out, "< %s: %d, the account has no such record", a.server, r.status)
			return recordAnswer{missing: true}, nil
		}
		sdk.Tracef(s.out, "< %s: %d, no record", a.server, r.status)
		return recordAnswer{refused: refusal(a.server, r)}, nil
	}
	rec, err := readRecord(r.body, s.net.host.Now())
	if err != nil {
		sdk.Tracef(s.out, "< %s: 200, an answer strata cannot read as a record", a.server)
		return recordAnswer{}, fmt.Errorf("%s answered for the record with something that is not written as a record is", a.server)
	}
	return recordAnswer{record: rec}, nil
}

// born is the start of the year the network appeared: the first account id was registered
// at plc.directory on 2022-11-17. No copy on it is older.
var born = time.Date(2022, 1, 1, 0, 0, 0, 0, time.UTC)

// maxBlobs bounds how many blobs of one record are kept: a post names four pictures.
const maxBlobs = 1024

// readRecord reads the answer of getRecord: {"uri": …, "cid": …, "value": {the record}}.
func readRecord(raw []byte, now time.Time) (record, error) {
	var wire struct {
		Value map[string]any `json:"value"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&wire); err != nil || wire.Value == nil {
		return record{}, errors.New("no record")
	}
	rec := record{blobs: map[string]int64{}}
	rec.collect(wire.Value)
	// The date is what the record's author wrote into it, and an author can write any:
	// posts brought over from elsewhere carry the dates they had there. A date before the
	// network existed, or after now, says nothing about a copy on it.
	if text, _ := wire.Value["createdAt"].(string); text != "" {
		if at, err := time.Parse(time.RFC3339Nano, text); err == nil && !at.Before(born) && !at.After(now) {
			rec.created = at.UTC()
		}
	}
	return rec, nil
}

// collect finds the blobs a piece of a record names, wherever they stand in it. A blob is
// written the same way in every kind of record, so no kind needs to be known (the
// specification of the data model, "blob Type"):
//
//	{"$type": "blob", "ref": {"$link": "<CID>"}, "mimeType": "…", "size": 123}
//
// and in records from the network's first months, without a size:
//
//	{"cid": "<CID>", "mimeType": "…"}
func (rec *record) collect(node any) {
	switch node := node.(type) {
	case []any:
		for _, item := range node {
			rec.collect(item)
		}
	case map[string]any:
		cid, isBlob := "", false
		_, hasKind := node["mimeType"].(string)
		if node["$type"] == "blob" {
			link, _ := node["ref"].(map[string]any)
			cid, isBlob = link["$link"].(string)
		} else if _, typed := node["$type"]; !typed && hasKind {
			cid, isBlob = node["cid"].(string)
		}
		if !isBlob {
			for _, item := range node {
				rec.collect(item)
			}
			return
		}
		if _, comparable := digestOf(cid); !comparable {
			rec.others++
			return
		}
		if len(rec.blobs) >= maxBlobs {
			return
		}
		rec.blobs[cid] = 0
		if number, stated := node["size"].(json.Number); stated {
			if size, err := number.Int64(); err == nil && size > 0 {
				rec.blobs[cid] = size
			}
		}
	}
}

// count is how many blobs the record names.
func (rec record) count() int { return len(rec.blobs) + rec.others }

const getRepoStatus = "com.atproto.sync.getRepoStatus"

// statusWords are the states a server gives for an account it does not show
// (com.atproto.sync.getRepoStatus), in the words of states in blob.go.
var statusWords = map[string]string{
	"deactivated": states["RepoDeactivated"],
	"suspended":   states["RepoSuspended"],
	"takendown":   states["RepoTakendown"],
	"deleted":     "was deleted",
}

// stateOf asks an account's server what state the account is in, where an answer about a
// record did not say: the server most accounts are on answers for a record of an account
// that is switched off as for one it never heard of. It returns "" for an account that is
// shown, and where the server does not say.
func (s *survey) stateOf(a account) string {
	r, err := s.send(request{method: "GET", host: a.server, url: a.xrpc(getRepoStatus, "did="+a.did),
		read: func(status int) bool { return status == 200 || status >= 400 }, limit: maxError})
	if err != nil {
		return ""
	}
	if r.status != 200 {
		state := states[errorOf(r).Name]
		if state != "" {
			sdk.Tracef(s.out, "< %s: %d, the account %s", a.server, r.status, state)
		} else {
			sdk.Tracef(s.out, "< %s: %d, it does not say what state the account is in", a.server, r.status)
		}
		return state
	}
	var wire struct {
		Active *bool  `json:"active"`
		Status string `json:"status"`
	}
	if json.Unmarshal(r.body, &wire) != nil || wire.Active == nil {
		sdk.Tracef(s.out, "< %s: 200, an answer that does not say what state the account is in", a.server)
		return ""
	}
	if *wire.Active {
		sdk.Tracef(s.out, "< %s: 200, the account is shown", a.server)
		return ""
	}
	state := statusWords[wire.Status]
	if state == "" {
		state = "is not shown at present"
	}
	sdk.Tracef(s.out, "< %s: 200, the account %s", a.server, state)
	return state
}
