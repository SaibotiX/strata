package bluesky

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/SaibotiX/strata/sdk"
)

// The one question about a file: "com.atproto.sync.getBlob?did=<account>&cid=<blob>", the
// call that hands out a blob. strata wants to know whether, not what, so it asks with HEAD,
// which the two most common kinds of server answer as they answer GET, without the bytes.
// A "Range" of one byte is no way: they ignore it and send the whole blob.
//
//	200          the account has the blob; Content-Length is its size
//	3xx          the server keeps its blobs in a store and sends the reader there: a yes if
//	             the address names the blob. The store is never asked.
//	400 and on   an error, whose name is in the body, which HEAD does not carry: the same
//	             question is put again with GET, and now the body is the error, a line.
//
// Some servers do not take HEAD (405). There the GET is the question: its answer to a blob
// the account has is the blob, of which strata reads the head and nothing more. The
// server has begun to send by then; how much is under way before it learns that nobody
// reads is not strata's to bound.
//
// The names of the errors are those of the lexicon of getBlob, and one more: the server
// most accounts are on answers a missing blob with "InvalidRequest" and the words "Blob
// not found", where the lexicon has "BlobNotFound".

const getBlob = "com.atproto.sync.getBlob"

// verdict is what a server said about one blob of one account.
type verdict int

const (
	absent   verdict = iota // the account has no such blob: the server's proof
	there                   // the account has it
	inactive                // the server shows nothing of this account at present
)

// blobAnswer is a server's answer about a blob.
type blobAnswer struct {
	verdict verdict
	size    int64  // 0 when the server did not state it
	store   string // the host a redirect named; "" when the server answered itself
	state   string // why nothing of the account is shown, in words for people
}

// states are the errors by which a server says that it shows nothing of an account, and
// the words for each. None is a "no" about the file: the account may hold it, and show it
// again tomorrow.
var states = map[string]string{
	"RepoDeactivated": "is switched off (deactivated: by its owner, or because it moved to another server)",
	"RepoSuspended":   "is suspended",
	"RepoTakendown":   "was taken down",
	"RepoNotFound":    "is not kept there (it was deleted, or moved without its document saying where)",
}

// isMissing reports whether an error says that the account has no such blob.
func isMissing(e xrpcError) bool {
	return e.Name == "BlobNotFound" ||
		(e.Name == "InvalidRequest" && strings.EqualFold(strings.TrimSpace(e.Message), "Blob not found"))
}

// askBlob asks an account's server whether the account has a blob. A yes that states no
// size (a redirect to a store, a 200 without Content-Length) is believed only if the
// server says no to a blob nobody holds: a web server that sends every address on, or
// answers 200 to all, would otherwise hold every file. A yes with a size needs no such
// proof: the core holds the size against the file's.
func (s *survey) askBlob(a account, cid string) (blobAnswer, error) {
	got, err := s.blobOnce(a, cid, "")
	if err != nil || got.verdict != there || got.size > 0 || cid == nobody {
		return got, err
	}
	control, err := s.blobOnce(a, nobody, " (a blob nobody holds: does it say yes to everything?)")
	if err != nil {
		return blobAnswer{}, fmt.Errorf("its yes stated no size and could not be confirmed: %w", err)
	}
	if control.verdict == there {
		return blobAnswer{}, fmt.Errorf("%s says yes in the same way to a blob that nobody holds: that is no yes, and it may be "+
			"no server of the AT Protocol", a.server)
	}
	return got, nil
}

// blobOnce puts the question about one blob of one account once in a call: a row and the
// links to records of the same account ask for the same blob, and the server says it once.
func (s *survey) blobOnce(a account, cid, note string) (blobAnswer, error) {
	return s.blobs.get(a.server+" "+a.did+" "+cid, func() (blobAnswer, error) { return s.putBlob(a, cid, note) })
}

// putBlob puts the question: with HEAD, and with GET where only the body can say what an
// error is.
func (s *survey) putBlob(a account, cid, note string) (blobAnswer, error) {
	q := request{method: "HEAD", host: a.server, url: a.xrpc(getBlob, "did="+a.did+"&cid="+cid)}
	r, err := s.send(q)
	if err != nil {
		return blobAnswer{}, err
	}
	if got, said, err := s.yes(a, cid, note, r); said {
		return got, err
	}
	if r.status == 405 || r.status == 501 {
		sdk.Tracef(s.out, "< %s: %d, it does not take HEAD: asked with GET, of whose answer only the head is read", a.server, r.status)
	} else {
		sdk.Tracef(s.out, "< %s: %d, an error, which only a GET spells out", a.server, r.status)
	}
	// Never the blob: the body of the GET is read only where it is an error's.
	q.method, q.read, q.limit = "GET", func(status int) bool { return status >= 400 }, maxError
	if r, err = s.send(q); err != nil {
		return blobAnswer{}, err
	}
	if got, said, err := s.yes(a, cid, note, r); said {
		return got, err
	}
	e := errorOf(r)
	if isMissing(e) {
		sdk.Tracef(s.out, "< %s: %d, the account has no such blob%s", a.server, r.status, note)
		return blobAnswer{verdict: absent}, nil
	}
	if state := states[e.Name]; state != "" {
		sdk.Tracef(s.out, "< %s: %d %s, the account %s", a.server, r.status, e.Name, state)
		return blobAnswer{verdict: inactive, state: state}, nil
	}
	sdk.Tracef(s.out, "< %s: %d, neither a yes nor a no", a.server, r.status)
	return blobAnswer{}, refusal(a.server, r)
}

// yes reads an answer that is the blob, or a redirect to it. said is false for every other
// answer: an error, which the caller reads.
func (s *survey) yes(a account, cid, note string, r *reply) (got blobAnswer, said bool, err error) {
	switch {
	case r.status == 200:
		got = blobAnswer{verdict: there, size: blobSize(r.header)}
		stated := "without saying how large it is"
		if got.size > 0 {
			stated = strconv.FormatInt(got.size, 10) + " bytes"
		}
		if kind := clean(r.header.Get("Content-Type"), 60); kind != "" {
			stated += ", " + kind
		}
		sdk.Tracef(s.out, "< %s: 200, the account has this blob%s: %s", a.server, note, stated)
		return got, true, nil
	case r.status/100 == 3:
		store, err := storeOf(r.header.Get("Location"), cid)
		if err != nil {
			sdk.Tracef(s.out, "< %s: %d, a redirect that does not name the blob", a.server, r.status)
			return blobAnswer{}, true, fmt.Errorf("%s answered %d and sends strata on to %v: that is neither a yes nor a no",
				a.server, r.status, err)
		}
		sdk.Tracef(s.out, "< %s: %d, it sends the reader on to %s, at an address that names the blob%s. strata does not go there.",
			a.server, r.status, store, note)
		return blobAnswer{verdict: there, store: store}, true, nil
	}
	return blobAnswer{}, false, nil
}

// blobSize reads the size a yes states for the blob; 0 when it states none that can be the
// blob's. An answer in a content coding states the size of the coded bytes.
func blobSize(h sdk.Header) int64 {
	if coding := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding"))); coding != "" && coding != "identity" {
		return 0
	}
	size, err := strconv.ParseInt(strings.TrimSpace(h.Get("Content-Length")), 10, 64)
	if err != nil || size < 0 {
		return 0
	}
	return size
}

// storeOf reads where a redirect leads, and returns the host if the address names the
// blob. Of an address from outside only the host is ever shown: the rest may be a signed
// permission. The error completes "sends strata on to ".
func storeOf(location, cid string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(location))
	if err != nil || len(location) > maxLink || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("no address strata can read")
	}
	host := strings.ToLower(u.Hostname())
	if !isPublicName(host) {
		return "", fmt.Errorf("an address that is not out on the internet")
	}
	if !strings.Contains(u.Path+"?"+u.RawQuery, cid) {
		return "", fmt.Errorf("%s, at an address that does not name the blob", host)
	}
	return host, nil
}

// stateError is the failure of an account whose server shows nothing of it.
func stateError(a account, state string) error {
	return fmt.Errorf("%s says the account %s %s: nothing of it is shown while that lasts, so strata cannot tell whether it holds the file",
		a.server, a.shown, state)
}
