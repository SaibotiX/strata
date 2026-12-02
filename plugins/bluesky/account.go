package bluesky

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

// An account of the AT Protocol has an id that never changes, its DID, and a name people
// use, its handle, which is a host name and can change. Where the account's files are is
// said by the document that belongs to the DID:
//
//	did:plc:<24 letters>   the document is at https://plc.directory/<DID>
//	did:web:<host>         the document is at https://<host>/.well-known/did.json
//
// A handle leads to its DID in the two ways the specification of handles names, and strata
// asks in no third: no resolver of anybody else is asked.
//
//	a text record   _atproto.<handle>, "did=<DID>", in the name system: the way the
//	                specification prefers, and the only one most handles on a domain of
//	                their own use (bsky.app)
//	a file          https://<handle>/.well-known/atproto-did, the DID as text: the way of
//	                hosts that name many accounts (name.bsky.social)
//
// The record is asked for first and decides. Where it names an account the file is not
// asked for: the specification prefers the record where the two disagree, so the file
// could change nothing. Where no record names one, the file is asked for. Either way the
// handle counts only once the account's own document claims it (resolve).

// ref names an account as it was written: by its DID or by a handle.
type ref struct {
	did    string
	handle string
}

func (r ref) String() string { return r.did + r.handle }

// directory is the one place did:plc documents are kept.
const directory = "plc.directory"

// readDID reads an account id of one of the two kinds the AT Protocol uses, in lower case.
func readDID(text string) (ref, error) {
	if id, plc := strings.CutPrefix(text, "did:plc:"); plc {
		if len(id) != 24 || strings.Trim(id, "abcdefghijklmnopqrstuvwxyz234567") != "" {
			return ref{}, errors.New("a did:plc id is did:plc: and 24 letters and digits")
		}
		return ref{did: text}, nil
	}
	if host, web := strings.CutPrefix(text, "did:web:"); web {
		// Only a host name: the AT Protocol takes no did:web with a path, and one with a
		// port only on the computer of whoever develops a server.
		if !isPublicName(host) {
			return ref{}, errors.New("a did:web id is did:web: and the name of a host on the internet")
		}
		return ref{did: text}, nil
	}
	return ref{}, errors.New("strata knows the two kinds of account id the AT Protocol uses, did:plc and did:web")
}

// readAccount reads what the user wrote for an account: a DID or a handle, in either case,
// a handle also with the @ people put before it.
func readAccount(typed string) (ref, error) {
	text := strings.ToLower(strings.TrimSpace(typed))
	switch {
	case text == "":
		return ref{}, errors.New("it names no account")
	case len(text) > maxLink:
		return ref{}, errors.New("it is longer than any account's name")
	case strings.HasPrefix(text, "did:"):
		return readDID(text)
	}
	handle := strings.TrimPrefix(text, "@")
	if strings.IndexFunc(handle, func(r rune) bool { return r >= utf8.RuneSelf }) >= 0 {
		// The protocol's own servers refuse such a handle too: it is written
		// and looked up in its ASCII form alone.
		return ref{}, errors.New("a handle is written in ASCII letters on this network: one with other letters is entered " +
			"in its \"xn--\" form, or enter the account's id (did:plc:…) instead")
	}
	if !isPublicName(handle) {
		return ref{}, errors.New("it is neither a handle, like name.bsky.social, nor an account id, like did:plc:…")
	}
	return ref{handle: handle}, nil
}

// noHosts are the top-level names under which no handle is valid and no server is asked:
// they lead nowhere, or to this computer and its network (the specification of handles,
// "Additional Non-Syntax Restrictions").
var noHosts = map[string]bool{"alt": true, "arpa": true, "example": true, "internal": true, "invalid": true,
	"local": true, "localhost": true, "onion": true, "test": true}

// isPublicName reports whether text can name a host out on the internet, in lower case: it
// is written as a host name is, and not under a name that is reserved. The Host refuses
// what leads to this computer anyway; this refuses what says so openly, before anyone is
// contacted.
func isPublicName(text string) bool {
	return isHandle(text) && !noHosts[text[strings.LastIndexByte(text, '.')+1:]]
}

// isHandle reports whether text is written as a handle is, which is how a host name is
// written, in lower case: at least two parts of letters, digits and hyphens, the last not
// starting with a digit, so that no address written in numbers passes.
func isHandle(text string) bool {
	if len(text) > 253 {
		return false
	}
	labels := strings.Split(text, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	last := labels[len(labels)-1]
	return last[0] < '0' || last[0] > '9'
}

// account is an account that was found: who it is, and which server keeps its files now.
type account struct {
	did    string
	shown  string // what people call it: the handle that was written, or else the DID
	server string // the host of its server, asked on port 443 over https
}

// xrpc is the address of a question to the account's server. Everything that goes into it
// was checked letter by letter, so nothing needs escaping and a trace shows what was sent.
func (a account) xrpc(method, parameters string) string {
	return "https://" + a.server + "/xrpc/" + method + "?" + parameters
}

// resolve finds an account: once in a call, whoever asks.
func (s *survey) resolve(r ref) (account, error) {
	return s.accounts.get(r.String(), func() (account, error) {
		did, shown := r.did, r.did
		if r.handle != "" {
			var err error
			if did, err = s.didOf(r.handle); err != nil {
				return account{}, err
			}
			shown = r.handle
		}
		doc, err := s.documents.get(did, func() (document, error) { return s.document(did) })
		if err != nil {
			return account{}, err
		}
		// A handle is an account's only if the account says so too: anybody can point a
		// host name at somebody else's account.
		if r.handle != "" && doc.handle != r.handle {
			claimed := "claims no handle"
			if doc.handle != "" {
				claimed = "calls itself " + doc.handle
			}
			sdk.Tracef(s.out, "The account %s %s: %s is not its handle.", did, claimed, r.handle)
			return account{}, fmt.Errorf("%w: the handle %s points to the account %s, which %s; if you mean that account, enter its id",
				sdk.ErrNotReady, shownHandle(r.handle), did, claimed)
		}
		return account{did: did, shown: shown, server: doc.server}, nil
	})
}

// didOf finds the account a handle belongs to: by its text record, or else at its host.
func (s *survey) didOf(handle string) (string, error) {
	did, unasked, err := s.didByRecord(handle)
	if err != nil || did != "" {
		return did, err
	}
	return s.didByFile(handle, unasked)
}

const (
	// recordLabel is the label a handle's text record stands under, before the handle.
	recordLabel = "_atproto"
	// recordPrefix starts the text record that names a handle's account. Records that do
	// not begin so are other protocols' and are passed over.
	recordPrefix = "did="
	// longestName is the longest name the name system can be asked about.
	longestName = 253
	// nameSystem stands for the name system in the memory of who was silent in a call.
	nameSystem = "the name system"
)

// enterID is the advice of every handle that leads to no account.
const enterID = "enter the account's id (did:plc:…) instead"

// didByRecord asks the name system for the text record of a handle. It returns the
// account the record names; "" where no record names one, with unasked saying why the name
// system could not be asked, if it could not; and an error where the handle is settled
// without its host: the records name several accounts, or something that is no account.
func (s *survey) didByRecord(handle string) (did string, unasked, err error) {
	name := recordLabel + "." + handle
	if len(name) > longestName {
		sdk.Tracef(s.out, "The handle %s is too long to have a text record: only its host is asked.", shownHandle(handle))
		return "", nil, nil
	}
	if err := s.ctx.Err(); err != nil {
		return "", nil, err
	}
	s.mu.Lock()
	why, silent := s.silent[nameSystem]
	s.mu.Unlock()
	if silent {
		sdk.Tracef(s.out, "The name system is not asked again: it did not answer a moment ago.")
		return "", why, nil
	}
	if s.late() {
		return "", nil, errOutOfTime
	}
	sdk.Tracef(s.out, "> TXT %s", name)
	records, err := s.net.host.LookupTXT(s.ctx, name)
	if err != nil {
		if gone := s.ctx.Err(); gone != nil {
			return "", nil, gone
		}
		sdk.Tracef(s.out, "< %s: no answer (%s)", name, clean(err.Error(), 200))
		s.mu.Lock()
		s.silent[nameSystem] = err
		s.mu.Unlock()
		return "", err, nil
	}
	var named []string // what the records name, each once
	for _, record := range records {
		if value, names := strings.CutPrefix(record, recordPrefix); names && !slices.Contains(named, value) {
			named = append(named, value)
		}
	}
	switch len(named) {
	case 0:
		sdk.Tracef(s.out, "< %s: no text record there names an account", name)
		return "", nil, nil
	case 1:
	default:
		// The specification of handles: "If multiple valid records with different DIDs are
		// present, resolution should fail."
		sdk.Tracef(s.out, "< %s: %d text records there name different accounts", name, len(named))
		return "", nil, fmt.Errorf("%w: the text records of the handle %s name %d different accounts, so the handle is nobody's until "+
			"its owner mends that: %s", sdk.ErrNotReady, handle, len(named), enterID)
	}
	found, err := readDID(named[0])
	if err != nil {
		sdk.Tracef(s.out, "< %s: a text record there names no account id", name)
		return "", nil, fmt.Errorf("%w: the text record of the handle %s names %s, which is no account id of the AT Protocol: %s",
			sdk.ErrNotReady, handle, strconv.Quote(clean(named[0], 80)), enterID)
	}
	sdk.Tracef(s.out, "< %s: a text record says the handle belongs to the account %s", name, found.did)
	return found.did, nil, nil
}

// didByFile asks a handle's own host which account the handle belongs to. unasked says why
// the name system could not be asked before, if it could not: then a host that names no
// account proves nothing about the handle, and the failure is that of what was not reached.
func (s *survey) didByFile(handle string, unasked error) (string, error) {
	// nowhere is the failure of a handle that its host does not lead on from either.
	nowhere := func(host string) error {
		if unasked != nil {
			return fmt.Errorf("the handle %s could not be looked up: its text record could not be looked up, and %s (or %s): %w",
				shownHandle(handle), host, enterID, unasked)
		}
		return fmt.Errorf("%w: strata could not find the account behind the handle %s: no text record of the name system names one, "+
			"and %s: check the handle, or %s", sdk.ErrNotReady, shownHandle(handle), host, enterID)
	}
	r, err := s.send(request{method: "GET", host: handle, url: "https://" + handle + "/.well-known/atproto-did",
		follow: true, read: func(status int) bool { return status/100 == 2 }, limit: maxHandleFile})
	if err != nil {
		tried := "no text record of the name system names its account"
		if unasked != nil {
			tried = "its text record could not be looked up"
		}
		return "", fmt.Errorf("the handle %s could not be looked up: %s, and its own host could not be asked (or %s): %w",
			shownHandle(handle), tried, enterID, err)
	}
	if r.status/100 != 2 {
		sdk.Tracef(s.out, "< %s: %d, it does not say there which account the handle belongs to", handle, r.status)
		return "", nowhere(fmt.Sprintf("its host answered %d where it would say so", r.status))
	}
	found, err := readDID(strings.TrimSpace(string(r.body)))
	if err != nil {
		sdk.Tracef(s.out, "< %s: %d, but with no account id", handle, r.status)
		return "", nowhere("its host answers there with no account id")
	}
	sdk.Tracef(s.out, "< %s: %d, the handle belongs to the account %s", handle, r.status, found.did)
	return found.did, nil
}

// shownHandle renders a handle for a sentence: a handle can be 253 letters long.
func shownHandle(handle string) string { return clean(handle, 80) }

// document is what an account's document says that strata needs.
type document struct {
	server string // the host of the server that keeps the account's files
	handle string // the handle the account claims; "" when it claims none
}

// revokedError is the failure of an account whose id the directory calls revoked (a
// "tombstone"). The protocol reads such an account as deleted, with all it kept: the
// directory's word ends the copies that were seen at it.
type revokedError struct{ did string }

func (e revokedError) Error() string {
	return "the account " + e.did + " no longer exists: " + directory + " says its id was revoked"
}

// document fetches and reads the document of an account.
func (s *survey) document(did string) (document, error) {
	host, target := directory, "https://"+directory+"/"+did
	if name, web := strings.CutPrefix(did, "did:web:"); web {
		host, target = name, "https://"+name+"/.well-known/did.json"
	}
	r, err := s.send(request{method: "GET", host: host, url: target,
		read: func(status int) bool { return status == 200 || status >= 400 }, limit: maxDocument})
	if err != nil {
		return document{}, err
	}
	switch {
	case r.status == 200:
	case r.status == 404 && host == directory:
		sdk.Tracef(s.out, "< %s: 404, it knows no such account", host)
		return document{}, fmt.Errorf("%w: %s, the directory of accounts, knows no account %s: check the id", sdk.ErrNotReady, directory, did)
	case r.status == 410 && host == directory:
		sdk.Tracef(s.out, "< %s: 410, the id of this account was revoked", host)
		return document{}, revokedError{did}
	case r.status == 404:
		sdk.Tracef(s.out, "< %s: 404, no account's document is there", host)
		return document{}, fmt.Errorf("%w: %s has no file /.well-known/did.json, so no account %s is there: check the id", sdk.ErrNotReady, host, did)
	default:
		sdk.Tracef(s.out, "< %s: %d, no document", host, r.status)
		return document{}, refusal(host, r)
	}
	doc, err := readDocument(did, r.body)
	if err != nil {
		sdk.Tracef(s.out, "< %s: 200, a document strata cannot use", host)
		return document{}, fmt.Errorf("the document of the account %s at %s %v", did, host, err)
	}
	sdk.Tracef(s.out, "< %s: 200, the account's files are kept at %s", host, doc.server)
	return doc, nil
}

// pdsType and pdsID mark, in an account's document, the server that keeps its data (the
// specification of DIDs, "DID Documents").
const (
	pdsType = "AtprotoPersonalDataServer"
	pdsID   = "#atproto_pds"
)

// readDocument reads what strata needs from an account's document. The error completes the
// sentence "the document of the account … at … ".
func readDocument(did string, raw []byte) (document, error) {
	var wire struct {
		ID          string `json:"id"`
		AlsoKnownAs []any  `json:"alsoKnownAs"`
		Service     []struct {
			ID       string `json:"id"`
			Type     string `json:"type"`
			Endpoint any    `json:"serviceEndpoint"`
		} `json:"service"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return document{}, errors.New("is not written as such a document is")
	}
	if wire.ID != did {
		return document{}, errors.New("is the document of another account")
	}
	var doc document
	for _, name := range wire.AlsoKnownAs {
		// The first name that is written as a handle is the one the account claims, also
		// one under a reserved name, which leads nowhere.
		text, _ := name.(string)
		if handle, at := strings.CutPrefix(text, "at://"); at && isHandle(strings.ToLower(handle)) {
			doc.handle = strings.ToLower(handle)
			break
		}
	}
	for _, service := range wire.Service {
		if service.Type != pdsType || (service.ID != pdsID && service.ID != did+pdsID) {
			continue
		}
		address, _ := service.Endpoint.(string)
		server, err := readServer(address)
		if err != nil {
			return document{}, err
		}
		doc.server = server
		return doc, nil // the first such entry counts
	}
	return document{}, errors.New("names no server that keeps the account's files")
}

// readServer reads the address of an account's server from its document, and returns its
// host. The document is written by the account, so the address is a stranger's word: it is
// taken only as https, on the port of https, at a host name out on the internet. The
// error completes the same sentence as readDocument's.
func readServer(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil || len(address) > maxLink || u.Host == "" || u.Opaque != "" {
		return "", errors.New("names its server by no address strata can read")
	}
	if u.Scheme != "https" {
		return "", errors.New("names a server without encryption (" + clean(u.Scheme, 20) + "), which strata does not ask")
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("names its server by more than a host, which the AT Protocol does not allow")
	}
	if port := u.Port(); port != "" && port != "443" {
		return "", errors.New("names a server on port " + clean(port, 10) + ": strata asks servers of the AT Protocol on the port of https, 443, only")
	}
	host := strings.ToLower(u.Hostname())
	if !isPublicName(host) {
		return "", errors.New("names a server that is no host out on the internet, which strata does not ask")
	}
	return host, nil
}
