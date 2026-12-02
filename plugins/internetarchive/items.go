package internetarchive

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

// The items of the archive, asked through two documented calls (the archive's developer
// pages and its search form):
//
//	GET /advancedsearch.php?q=<query>&fl[]=<field>..&rows=<n>&page=1&output=json
//	    200 {"response":{"numFound":n,"docs":[{..}]}}; a query it cannot read gets
//	    200 {"error":".."}. It searches what people wrote about an item (title, description,
//	    subjects), in a field:value query language. It has no index of file names or hashes.
//	GET /metadata/<identifier>?extended_err=1
//	    200 with the item's record: "files" lists every file with "name" (a path inside the
//	    item), "size", "mtime" (Unix seconds), "sha1", "md5" and "crc32", most of them as
//	    strings. 200 {} for an identifier it has no trace of (its pages say an empty list;
//	    both are read). "is_dark": the item is withdrawn from view. With extended_err=1 an
//	    item it knows of but cannot show is {"error":"..","errcode":n}; 104 is "deleted".
//
// So a file is found by its name only where an uploader wrote that name into the item's
// description, most often as its title: the name is searched as a phrase, the first few
// items are read, and their files of that name are reported with what the archive states
// about them. Nothing here is addressed by hash, so no answer is proof that the archive
// lacks a file.
const (
	itemsHost    = "archive.org"
	searchBase   = "https://" + itemsHost + "/advancedsearch.php"
	metadataBase = "https://" + itemsHost + "/metadata/"
	detailsBase  = "https://" + itemsHost + "/details/"
	downloadBase = "https://" + itemsHost + "/download/"

	// nameItems is how many of the items that mention a file's name are read.
	nameItems = 5
	// knownItems is how many items with known copies are read again in one survey.
	knownItems = 20
	// maxName is the longest file name asked by, and the longest path of a file reported.
	maxName = 1024
)

// searchItems asks the items by words and reports each item found, as the page that shows it.
func (a *ask) searchItems(ctx context.Context, words string, limit int) error {
	docs, total, err := a.query(ctx, words, limit, "identifier", "title", "publicdate", "item_size")
	if err != nil {
		return err
	}
	shown := 0
	for _, doc := range docs {
		id := string(doc.Identifier)
		if !validID(id) || shown == limit {
			continue
		}
		shown++
		s := sdk.Sighting{Locator: detailsBase + id, Title: clip(string(doc.Title)), Holder: itemsHost}
		if s.Title == "" {
			s.Title = id
		}
		if size, err := strconv.ParseInt(string(doc.ItemSize), 10, 64); err == nil && size > 0 {
			s.Size = size // all files of the item together
		}
		if public, err := time.Parse(time.RFC3339, string(doc.PublicDate)); err == nil {
			s.Born = a.net.plausible(public) // the archive's record of its own item: not witnessed
		}
		a.found(s)
	}
	a.tracef("< %s: 200, %d %s, of %d that match", a.host, shown, plural(shown, "item", "items"), max(total, shown))
	return nil
}

// checkItems makes one search that gives nothing away: for the collection every upload without
// a better place lands in.
func (a *ask) checkItems(ctx context.Context) error {
	if _, _, err := a.query(ctx, "identifier:opensource", 1, "identifier"); err != nil {
		return err
	}
	a.tracef("< %s: 200, the search answers", a.host)
	return nil
}

// doc is one item in a search answer.
type doc struct {
	Identifier text `json:"identifier"`
	Title      text `json:"title"`
	PublicDate text `json:"publicdate"`
	ItemSize   text `json:"item_size"`
}

// query puts one search to the archive and returns the first rows items with the fields
// asked for, and how many items match in all.
func (a *ask) query(ctx context.Context, q string, rows int, fields ...string) ([]doc, int, error) {
	target := searchBase + "?" + url.Values{"q": {q}, "fl[]": fields, "rows": {strconv.Itoa(rows)},
		"page": {"1"}, "output": {"json"}}.Encode()
	r, err := a.get(ctx, target, target, listAnswer)
	if err != nil {
		return nil, 0, err
	}
	if r.status != 200 {
		return nil, 0, a.refused(r)
	}
	var answer struct {
		Error    text `json:"error"`
		Response *struct {
			NumFound text  `json:"numFound"`
			Docs     []doc `json:"docs"`
		} `json:"response"`
	}
	if err := a.decode(r, &answer); err != nil {
		return nil, 0, err
	}
	if answer.Error != "" {
		a.tracef("< %s: 200, but it could not read the question", a.host)
		return nil, 0, fmt.Errorf("%s could not read the question; it says: %s", a.host, clip(string(answer.Error)))
	}
	if answer.Response == nil {
		a.tracef("< %s: 200, but not the answer of a search", a.host)
		return nil, 0, a.unreadable(r.body)
	}
	total, _ := strconv.Atoi(string(answer.Response.NumFound))
	return answer.Response.Docs, max(total, 0), nil
}

// locateFiles reads again every item that held a copy strata knows of, then looks for more
// copies by the file's name, if there is one to tell. A returned error means the source
// could not be asked further; an item that cannot be read is no such error.
func (a *ask) locateFiles(ctx context.Context, label string, limit int, known []sdk.Sighting) error {
	var order []string
	copies := map[string][]string{} // identifier -> the known locators in that item
	for _, k := range known {
		id, ok := itemOf(k.Locator)
		if !ok {
			a.tracef("A known copy is not re-checked: its address is not that of a file in an item.")
			continue
		}
		if copies[id] == nil {
			order = append(order, id)
		}
		copies[id] = append(copies[id], k.Locator)
	}
	if extra := len(order) - knownItems; extra > 0 {
		a.tracef("%d %s with known copies %s not read again: strata reads %d in one survey.",
			extra, plural(extra, "item", "items"), plural(extra, "is", "are"), knownItems)
		order = order[:knownItems]
	}
	read := map[string]bool{}
	settled := false // a known copy was answered for: still there, or gone
	for _, id := range order {
		if ctx.Err() != nil {
			return nil // cut short: what is left stays unasked, which is nobody's failure
		}
		it, err := a.item(ctx, id)
		if err != nil {
			return err
		}
		read[id] = true
		settled = settled || it.state != itemWithheld
		limit -= a.report(it, label, limit, copies[id])
	}
	if label == "" {
		return nil
	}
	if ctx.Err() != nil {
		return nil
	}
	docs, total, err := a.query(ctx, phrase(label), nameItems, "identifier")
	if err != nil {
		return err
	}
	var ids []string
	for _, doc := range docs {
		if id := string(doc.Identifier); validID(id) && !read[id] && len(ids) < nameItems {
			ids, read[id] = append(ids, id), true
		}
	}
	if total = max(total, len(docs)); total == 0 {
		a.tracef("< %s: 200, no item mentions the name", a.host)
	} else {
		a.tracef("< %s: 200, %d %s the name; reading %d of them", a.host, total, plural(total, "item mentions", "items mention"), len(ids))
	}
	named := 0
	for _, id := range ids {
		if ctx.Err() != nil {
			return nil
		}
		it, err := a.item(ctx, id)
		if err != nil {
			return err
		}
		named += a.report(it, label, limit-named, nil)
	}
	if named == 0 && !settled {
		// Asked by the name, to the end, and no copy to report and no "no". A known copy
		// that was found or is gone said as much already; one in an item that is
		// withheld failed beside this, and does not take it back.
		sdk.Unsure(a.out, a.row.ID)
	}
	return nil
}

// phrase writes a file name as one phrase of the archive's query language.
func phrase(name string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(name) + `"`
}

// askable returns a file name the items can be asked by, or "" for none.
func askable(label string) string {
	label = strings.TrimSpace(label)
	if len(label) > maxName || !utf8.ValidString(label) || strings.ContainsFunc(label, isControl) {
		return ""
	}
	return label
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

// item is what the archive said about one item.
type item struct {
	id    string
	state itemState
	// why says, for an item that is withheld, what the archive said, in words for people.
	why   string
	files []itemFile
}

type itemState int

const (
	itemListed   itemState = iota // the record lists the item's files
	itemMissing                   // the archive has no such item, or says it was deleted
	itemWithheld                  // the item exists, or may, but its files are not shown
)

// itemFile is one entry of an item's list of files.
type itemFile struct {
	Name  text `json:"name"`
	Size  text `json:"size"`
	MTime text `json:"mtime"`
	SHA1  text `json:"sha1"`
	MD5   text `json:"md5"`
	CRC32 text `json:"crc32"`
}

// deleted is the archive's extended error code for an item that was deleted.
const deleted = "104"

// item reads the record of one item. An error means the archive could not be asked.
func (a *ask) item(ctx context.Context, id string) (item, error) {
	target := metadataBase + id + "?extended_err=1"
	r, err := a.get(ctx, target, target, itemAnswer)
	if errors.Is(err, errTooLarge) {
		return item{id: id, state: itemWithheld, why: "its list of files is longer than strata reads"}, nil
	}
	if err != nil {
		return item{}, err
	}
	if r.status != 200 {
		return item{}, a.refused(r)
	}
	if body := strings.TrimSpace(string(r.body)); body == "{}" || body == "[]" {
		a.tracef("< %s: 200, no such item", a.host)
		return item{id: id, state: itemMissing}, nil
	}
	var record struct {
		Error   text       `json:"error"`
		ErrCode text       `json:"errcode"`
		IsDark  any        `json:"is_dark"`
		Files   []itemFile `json:"files"`
	}
	if err := a.decode(r, &record); err != nil {
		return item{}, err
	}
	switch {
	case record.ErrCode == deleted:
		a.tracef("< %s: 200, the item was deleted", a.host)
		return item{id: id, state: itemMissing}, nil
	case record.Error != "" || record.ErrCode != "":
		a.tracef("< %s: 200, but it cannot show the item now", a.host)
		return item{id: id, state: itemWithheld, why: "the archive cannot show the item now; it says: " +
			clip(string(record.Error)+" (code "+string(record.ErrCode)+")")}, nil
	case record.IsDark == true || record.IsDark == "true":
		a.tracef("< %s: 200, the item is withdrawn from public view", a.host)
		return item{id: id, state: itemWithheld, why: "the archive has withdrawn the item from public view; it does not say that the files are deleted"}, nil
	case record.Files == nil:
		a.tracef("< %s: 200, but not the record of an item", a.host)
		return item{}, a.unreadable(r.body)
	}
	return item{id: id, files: record.Files}, nil
}

// report tells what one item's record means for the copies strata knows in it, and reports
// at most budget of its other files that carry the name asked by. It returns how many of
// those it reported.
func (a *ask) report(it item, label string, budget int, known []string) int {
	switch it.state {
	case itemMissing:
		for _, locator := range known {
			a.out.Gone(a.row.ID, locator)
		}
		return 0
	case itemWithheld:
		if len(known) > 0 {
			// Withheld is not gone: the archive may show the item again.
			a.out.Failed(a.row.ID, fmt.Errorf("item %s: %s", it.id, it.why))
		} else {
			a.tracef("Item %s is passed over: %s.", it.id, it.why)
		}
		return 0
	}
	pending := map[string]bool{}
	for _, locator := range known {
		pending[locator] = true
	}
	done := map[string]bool{}
	named, still := 0, 0
	for _, f := range it.files {
		s, ok := a.fileSighting(it.id, f)
		if !ok || done[s.Locator] {
			continue
		}
		switch {
		case pending[s.Locator]:
			delete(pending, s.Locator)
			still++
		case label != "" && named < budget && strings.EqualFold(path.Base(string(f.Name)), label):
			named++
		default:
			continue
		}
		done[s.Locator] = true
		a.found(s)
	}
	lost := 0
	for _, locator := range known {
		if pending[locator] {
			lost++
			a.out.Gone(a.row.ID, locator) // the item's own list no longer has the file
		}
	}
	said := fmt.Sprintf("< %s: 200, %d %s listed", a.host, len(it.files), plural(len(it.files), "file", "files"))
	more := ""
	if len(known) > 0 {
		said += fmt.Sprintf(", %d known %s still there, %d no longer", still, plural(still, "copy", "copies"), lost)
		more = "more "
	}
	if label != "" {
		said += fmt.Sprintf(", %d %swith the name", named, more)
	}
	a.tracef("%s", said)
	return named
}

// fileSighting states what an item's list says about one of its files. It reports false
// for an entry without a usable name.
func (a *ask) fileSighting(id string, f itemFile) (sdk.Sighting, bool) {
	locator, ok := fileLocator(id, string(f.Name))
	if !ok {
		return sdk.Sighting{}, false
	}
	s := sdk.Sighting{Locator: locator, Title: clip(path.Base(string(f.Name))), Holder: itemsHost + "/details/" + id}
	if size, err := strconv.ParseInt(string(f.Size), 10, 64); err == nil && size > 0 {
		s.Size = size
	}
	if seconds, err := strconv.ParseInt(string(f.MTime), 10, 64); err == nil {
		s.Born = a.net.plausible(time.Unix(seconds, 0)) // the archive about its own copy: not witnessed
	}
	for _, name := range []struct {
		scheme string
		value  text
		bytes  int
	}{{"sha1", f.SHA1, 20}, {"md5", f.MD5, 16}, {"crc32", f.CRC32, 4}} {
		if value := strings.ToLower(string(name.value)); isHex(value, name.bytes) {
			s.Names = append(s.Names, sdk.Name{Scheme: name.scheme, Value: value})
		}
	}
	if len(s.Names) > 0 {
		s.Proof = sdk.Asserted
	}
	return s, true
}

// fileLocator builds the address of a file in an item: the archive's download address,
// each part of the file's path escaped on its own. It reports false for a name that is no
// path inside an item.
func fileLocator(id, name string) (string, bool) {
	if name == "" || len(name) > maxName || !utf8.ValidString(name) || strings.ContainsFunc(name, isControl) {
		return "", false
	}
	parts := strings.Split(name, "/")
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
		parts[i] = url.PathEscape(part)
	}
	return downloadBase + id + "/" + strings.Join(parts, "/"), true
}

// itemOf returns the identifier of the item a file's locator lies in.
func itemOf(locator string) (string, bool) {
	rest, ok := strings.CutPrefix(locator, downloadBase)
	if !ok {
		return "", false
	}
	id, file, ok := strings.Cut(rest, "/")
	return id, ok && file != "" && validID(id)
}

// validID reports whether id can be an item's identifier: letters, digits, dot, hyphen and
// underscore, at most 100 of them. Only such a string is ever put into an address.
func validID(id string) bool {
	if id == "" || len(id) > 100 || id == "." || id == ".." {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '-' && c != '_' {
			return false
		}
	}
	return true
}
