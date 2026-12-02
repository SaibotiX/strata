// Package ledger is strata's memory: the library of files the user follows, every name of
// each, the links the user gave for it, every copy a network ever showed, and what each
// network answered over time.
//
// Answers are stored as spans, not samples. A span is a run of surveys in which a network
// gave the same evidence about a file: found, or nothing. Surveys that produced no evidence
// (unsure, failed, skipped) never open or close a span, so a network that could not be asked
// is never booked as having forgotten.
package ledger

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"time"

	_ "modernc.org/sqlite" // the SQLite driver, pure Go

	"github.com/SaibotiX/strata/internal/engine"
	"github.com/SaibotiX/strata/sdk"
)

// steps builds the database: step n takes a ledger of format n to format n+1, and a new
// ledger takes them all. A step that shipped is never edited: a change of format is a new
// step. The number of steps a file has taken is stored in it; a file that has taken more
// than this strata knows is refused rather than misread.
var steps = []string{`
CREATE TABLE files (
	id       TEXT PRIMARY KEY,           -- the file's SHA-256, lower-case hex
	size     INTEGER NOT NULL,
	label    TEXT NOT NULL,              -- the file's name
	path     TEXT NOT NULL,              -- where it was when added; '' if it came through the browser
	by_name  INTEGER NOT NULL,           -- may networks be told the file's name
	added_at INTEGER NOT NULL
) STRICT;
CREATE TABLE names (
	file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
	scheme  TEXT NOT NULL,
	value   TEXT NOT NULL,
	PRIMARY KEY (file_id, scheme)
) STRICT;                                -- keeps its rowid: names are listed in the order they were computed
CREATE INDEX names_by_value ON names(scheme, value);
CREATE TABLE copies (
	file_id    TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
	network    TEXT NOT NULL,
	source     TEXT NOT NULL,
	locator    TEXT NOT NULL,
	lead       INTEGER NOT NULL,         -- a link the user supplied that no network has confirmed yet
	sighting   TEXT NOT NULL,            -- what the network said, as JSON
	match      TEXT NOT NULL,            -- exact, probable or name; '' for a lead
	born       INTEGER,                  -- earliest time the network vouches for
	first_seen INTEGER,
	last_seen  INTEGER,
	gone_at    INTEGER,                  -- when its holder said it is gone
	PRIMARY KEY (file_id, network, source, locator)
) STRICT, WITHOUT ROWID;
CREATE TABLE spans (
	file_id  TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
	network  TEXT NOT NULL,
	outcome  TEXT NOT NULL,              -- found or nothing
	first_at INTEGER NOT NULL,
	last_at  INTEGER NOT NULL,
	checks   INTEGER NOT NULL,
	PRIMARY KEY (file_id, network, first_at)
) STRICT, WITHOUT ROWID;
CREATE TABLE attempts (                  -- the latest survey of each file on each network, whatever came of it
	file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
	network TEXT NOT NULL,
	at      INTEGER NOT NULL,
	outcome TEXT NOT NULL,
	reason  TEXT NOT NULL,
	message TEXT NOT NULL,
	PRIMARY KEY (file_id, network)
) STRICT, WITHOUT ROWID;
`, `
-- A link the user gives belongs to the file, not to one network: every network that can check
-- such links is handed it. Format 1 kept a link as a copy of the one network that would check
-- it, marked "lead" until confirmed; the web was the only network whose copies without a
-- source were links.
CREATE TABLE leads (
	file_id  TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
	link     TEXT NOT NULL,              -- exactly as the user gave it
	shared   INTEGER NOT NULL,           -- may networks that pass a link on to others be told it
	added_at INTEGER NOT NULL,
	PRIMARY KEY (file_id, link)
) STRICT, WITHOUT ROWID;
INSERT INTO leads (file_id, link, shared, added_at)
	SELECT DISTINCT c.file_id, c.locator, 0, f.added_at FROM copies c JOIN files f ON f.id = c.file_id
	WHERE c.lead = 1 OR (c.network = 'web' AND c.source = '');
DELETE FROM copies WHERE lead = 1;
ALTER TABLE copies DROP COLUMN lead;
ALTER TABLE copies ADD COLUMN via TEXT NOT NULL DEFAULT '';               -- the user's link that led to the copy
ALTER TABLE copies ADD COLUMN born_witnessed INTEGER NOT NULL DEFAULT 0;  -- a third party recorded born itself
`, `
-- A name can hold under a profile: the same bytes are called something else when they are cut
-- into blocks another way. A file then has several names of one scheme, one for each profile.
-- The index by value went with the old table: no question was ever asked through it.
CREATE TABLE named (
	file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
	scheme  TEXT NOT NULL,
	profile TEXT NOT NULL,               -- '' for a name that depends on the bytes alone
	value   TEXT NOT NULL,
	PRIMARY KEY (file_id, scheme, profile)
) STRICT;                                -- keeps its rowid: names are listed in the order they were computed
INSERT INTO named (file_id, scheme, profile, value) SELECT file_id, scheme, '', value FROM names ORDER BY rowid;
DROP TABLE names;
ALTER TABLE named RENAME TO names;
`}

// ErrNoFile is returned for a file id the library does not hold.
var ErrNoFile = errors.New("this file is not in the library")

// ErrNoLead is returned for a link the file does not have.
var ErrNoLead = errors.New("this file has no such link")

// Ledger is the open database. It is safe for concurrent use.
type Ledger struct {
	db *sql.DB
}

// Open opens the ledger at path, creating it when it does not exist.
func Open(path string) (*Ledger, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open the ledger: %w", err)
	}
	dsn := url.URL{Scheme: "file", Path: abs, RawQuery: "_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)" +
		"&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_txlock=immediate"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, fmt.Errorf("cannot open the ledger: %w", err)
	}
	db.SetMaxOpenConns(1) // SQLite has one writer; one connection keeps every statement in order
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		db.Close()
		return nil, fmt.Errorf("cannot read the ledger at %s: %w", path, err)
	}
	if version > len(steps) {
		db.Close()
		return nil, fmt.Errorf("the ledger at %s was written by a newer strata (format %d, this one reads %d)", path, version, len(steps))
	}
	for ; version < len(steps); version++ {
		if err := step(db, version); err != nil {
			db.Close()
			return nil, fmt.Errorf("cannot bring the ledger at %s to format %d: %w", path, version+1, err)
		}
	}
	return &Ledger{db: db}, nil
}

// step takes the database from format n to n+1, wholly or not at all.
func step(db *sql.DB, n int) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(steps[n] + fmt.Sprintf("PRAGMA user_version = %d;", n+1)); err != nil {
		return err
	}
	return tx.Commit()
}

// Close closes the database.
func (l *Ledger) Close() error { return l.db.Close() }

// File is one file of the library.
type File struct {
	ID      string     `json:"id"` // its SHA-256
	Size    int64      `json:"size"`
	Label   string     `json:"label"`
	Path    string     `json:"path,omitempty"`
	ByName  bool       `json:"by_name"`
	AddedAt time.Time  `json:"added_at"`
	Names   []sdk.Name `json:"names"`
}

// AddFile puts a file into the library. Adding a file that is already there only refreshes
// its label, its path and its names: its history is kept. The names given take the place of
// all it had, because a name can depend on the file's name, and one made from the earlier
// file name is no longer what the file is asked about by. It reports whether the file was new.
func (l *Ledger) AddFile(f File) (bool, error) {
	tx, err := l.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO files (id, size, label, path, by_name, added_at) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO NOTHING`, f.ID, f.Size, f.Label, f.Path, f.ByName, f.AddedAt.Unix())
	if err != nil {
		return false, err
	}
	inserted, _ := res.RowsAffected()
	if inserted == 0 {
		if _, err := tx.Exec(`UPDATE files SET label = ?, path = CASE WHEN ? = '' THEN path ELSE ? END WHERE id = ?`,
			f.Label, f.Path, f.Path, f.ID); err != nil {
			return false, err
		}
		if _, err := tx.Exec(`DELETE FROM names WHERE file_id = ?`, f.ID); err != nil {
			return false, err
		}
	}
	if err := name(tx, f.ID, f.Names); err != nil {
		return false, err
	}
	return inserted > 0, tx.Commit()
}

// name writes names of a file: each takes the place of the one the file had under the same
// scheme and profile.
func name(tx *sql.Tx, fileID string, names []sdk.Name) error {
	for _, n := range names {
		if _, err := tx.Exec(`INSERT INTO names (file_id, scheme, profile, value) VALUES (?, ?, ?, ?)
			ON CONFLICT (file_id, scheme, profile) DO UPDATE SET value = excluded.value`, fileID, n.Scheme, n.Profile, n.Value); err != nil {
			return err
		}
	}
	return nil
}

// AddNames gives a file of the library names it did not have, as when its bytes were read
// again after a network brought a new way to name them.
func (l *Ledger) AddNames(fileID string, names []sdk.Name) error {
	tx, err := l.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var there int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM files WHERE id = ?`, fileID).Scan(&there); err != nil {
		return err
	}
	if there == 0 {
		return ErrNoFile
	}
	if err := name(tx, fileID, names); err != nil {
		return err
	}
	return tx.Commit()
}

// File returns one file of the library with all its names.
func (l *Ledger) File(id string) (File, error) {
	files, err := l.files(`WHERE id = ?`, id)
	if err != nil {
		return File{}, err
	}
	if len(files) == 0 {
		return File{}, ErrNoFile
	}
	return files[0], nil
}

// Files returns the library, newest first.
func (l *Ledger) Files() ([]File, error) {
	return l.files(`ORDER BY added_at DESC, id`)
}

func (l *Ledger) files(where string, args ...any) ([]File, error) {
	rows, err := l.db.Query(`SELECT id, size, label, path, by_name, added_at FROM files `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var files []File
	for rows.Next() {
		var f File
		var added int64
		if err := rows.Scan(&f.ID, &f.Size, &f.Label, &f.Path, &f.ByName, &added); err != nil {
			return nil, err
		}
		f.AddedAt = time.Unix(added, 0).UTC()
		files = append(files, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range files {
		names, err := l.db.Query(`SELECT scheme, profile, value FROM names WHERE file_id = ? ORDER BY rowid`, files[i].ID)
		if err != nil {
			return nil, err
		}
		for names.Next() {
			var n sdk.Name
			if err := names.Scan(&n.Scheme, &n.Profile, &n.Value); err != nil {
				names.Close()
				return nil, err
			}
			files[i].Names = append(files[i].Names, n)
		}
		names.Close()
		if err := names.Err(); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// RemoveFile takes a file out of the library together with everything known about it.
func (l *Ledger) RemoveFile(id string) error {
	return l.mustTouch(l.db.Exec(`DELETE FROM files WHERE id = ?`, id))
}

// SetByName records whether networks may be told the file's name.
func (l *Ledger) SetByName(id string, byName bool) error {
	return l.mustTouch(l.db.Exec(`UPDATE files SET by_name = ? WHERE id = ?`, byName, id))
}

func (l *Ledger) mustTouch(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoFile
	}
	return nil
}

// Copy is one copy of a file that a network showed at some time.
type Copy struct {
	Network  string       `json:"network"`
	Sighting sdk.Sighting `json:"sighting"`
	Match    engine.Match `json:"match,omitempty"`
	// FirstSeen and LastSeen bound the surveys in which the copy was there. Both are zero
	// for a link of the user's that was never seen: its holder said at once that it is gone.
	FirstSeen time.Time `json:"first_seen,omitzero"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
	// GoneAt is when its holder said the copy is gone; zero while that never happened.
	GoneAt time.Time `json:"gone_at,omitzero"`
}

// Lead is a link where the user says a copy of a file lives. It belongs to the file: every
// network that can check such links is handed it.
type Lead struct {
	// Link is the link exactly as the user gave it.
	Link string `json:"link"`
	// Shared says the user allowed the link to be told to networks that pass a link on to
	// someone other than its own host.
	Shared  bool      `json:"shared"`
	AddedAt time.Time `json:"added_at"`
	// Checked says a network has reported on the link: a copy at it or one it led to, or
	// its holder's word that nothing is there.
	Checked bool `json:"checked"`
}

// answers is the SQL condition under which a row of copies reports on a link: the link led
// to the copy, or the copy is the one at the link's own address. link is the SQL expression
// for the link, a parameter or a column.
func answers(link string) string {
	return `(copies.via = ` + link + ` OR (copies.source = '' AND copies.locator = ` + link + `))`
}

// AddLead records a link for a file. A link that is already there keeps its date and takes
// the new answer to "may it be passed on".
func (l *Ledger) AddLead(fileID string, lead Lead) error {
	return l.mustTouch(l.db.Exec(`INSERT INTO leads (file_id, link, shared, added_at)
		SELECT id, ?, ?, ? FROM files WHERE id = ?
		ON CONFLICT (file_id, link) DO UPDATE SET shared = excluded.shared`, lead.Link, lead.Shared, lead.AddedAt.Unix(), fileID))
}

// RemoveLead takes a link back, with every copy that reports on it: nobody is asked about
// the link or about what it led to again.
func (l *Ledger) RemoveLead(fileID, link string) error {
	tx, err := l.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM leads WHERE file_id = ? AND link = ?`, fileID, link)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoLead
	}
	if _, err := tx.Exec(`DELETE FROM copies WHERE file_id = ?1 AND `+answers("?2"), fileID, link); err != nil {
		return err
	}
	return tx.Commit()
}

// Leads returns the links the user gave for a file, oldest first.
func (l *Ledger) Leads(fileID string) ([]Lead, error) {
	rows, err := l.db.Query(`SELECT link, shared, added_at,
			EXISTS (SELECT 1 FROM copies WHERE copies.file_id = leads.file_id AND `+answers("leads.link")+`)
		FROM leads WHERE file_id = ? ORDER BY added_at, link`, fileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var leads []Lead
	for rows.Next() {
		var lead Lead
		var added int64
		if err := rows.Scan(&lead.Link, &lead.Shared, &added, &lead.Checked); err != nil {
			return nil, err
		}
		lead.AddedAt = time.Unix(added, 0).UTC()
		leads = append(leads, lead)
	}
	return leads, rows.Err()
}

// Copies returns every copy of a file the ledger knows, newest first.
func (l *Ledger) Copies(fileID string) ([]Copy, error) {
	return l.copies(`WHERE file_id = ? ORDER BY last_seen DESC, network, locator`, fileID)
}

// Known returns what one network may re-check about a file: the copies it showed before
// that are not known to be gone, and then every link that has no such copy at its own
// address. links are the user's links this network may be told. A link is the user's wish to
// watch an address, so it is asked about again after its holder said no: a file that comes
// back is seen, and a no that was wrong mends itself. A copy a link led to names that link,
// so it is handed back only while the network may be told the link.
func (l *Ledger) Known(fileID, network string, links []string) ([]sdk.Sighting, error) {
	copies, err := l.copies(`WHERE file_id = ? AND network = ? ORDER BY gone_at IS NOT NULL, last_seen DESC, locator`, fileID, network)
	if err != nil {
		return nil, err
	}
	told := map[string]bool{}
	for _, link := range links {
		told[link] = true
	}
	var known []sdk.Sighting
	there := map[string]bool{} // a link's own address with a copy that is handed back as such
	for _, c := range copies {
		if c.GoneAt.IsZero() && (c.Sighting.Via == "" || told[c.Sighting.Via]) {
			known = append(known, c.Sighting)
			there[c.Sighting.Locator] = there[c.Sighting.Locator] || c.Sighting.Source == ""
		}
	}
	for _, link := range links {
		if !there[link] {
			known = append(known, sdk.Sighting{Locator: link})
		}
	}
	return known, nil
}

// Unseen returns those of the user's links at whose own address one network never saw a
// copy of the file. A holder's "no" about such a link is no copy that went.
func (l *Ledger) Unseen(fileID, network string, links []string) ([]string, error) {
	copies, err := l.copies(`WHERE file_id = ? AND network = ? AND source = '' AND first_seen IS NOT NULL`, fileID, network)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, c := range copies {
		seen[c.Sighting.Locator] = true
	}
	var unseen []string
	for _, link := range links {
		if !seen[link] {
			unseen = append(unseen, link)
		}
	}
	return unseen, nil
}

// Held returns the copies of a file one network holds as far as the ledger knows: those it
// showed, that count as the file, and that no holder has since said are gone.
func (l *Ledger) Held(fileID, network string) ([]engine.Held, error) {
	copies, err := l.copies(`WHERE file_id = ? AND network = ? AND gone_at IS NULL
		AND match IN ('exact', 'probable') ORDER BY source, locator`, fileID, network)
	if err != nil {
		return nil, err
	}
	held := make([]engine.Held, len(copies))
	for i, c := range copies {
		held[i] = engine.Held{Source: c.Sighting.Source, Locator: c.Sighting.Locator}
	}
	return held, nil
}

func (l *Ledger) copies(where string, args ...any) ([]Copy, error) {
	rows, err := l.db.Query(`SELECT network, sighting, match, born, born_witnessed, first_seen, last_seen, gone_at FROM copies `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var copies []Copy
	for rows.Next() {
		var c Copy
		var raw string
		var born, first, last, gone sql.NullInt64
		var witnessed bool
		if err := rows.Scan(&c.Network, &raw, &c.Match, &born, &witnessed, &first, &last, &gone); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &c.Sighting); err != nil {
			return nil, fmt.Errorf("the ledger holds an unreadable copy of %s: %w", c.Network, err)
		}
		// The columns keep the earliest birth any survey reported, and whether that one
		// was witnessed, also when a later sighting of the same copy carried none.
		c.Sighting.Born, c.Sighting.BornWitnessed = fromUnix(born), witnessed
		c.FirstSeen, c.LastSeen, c.GoneAt = fromUnix(first), fromUnix(last), fromUnix(gone)
		copies = append(copies, c)
	}
	return copies, rows.Err()
}

func fromUnix(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return time.Unix(v.Int64, 0).UTC()
}

func toUnix(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.Unix()
}

// Record books what one network answered about a file at one time.
func (l *Ledger) Record(fileID string, at time.Time, r engine.Result) error {
	tx, err := l.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM files WHERE id = ?`, fileID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return ErrNoFile
	}
	now := at.Unix()
	for _, s := range r.Sightings {
		if s.Match == engine.Different {
			continue // other bytes: not a copy of this file
		}
		raw, err := json.Marshal(s.Sighting)
		if err != nil {
			return err
		}
		// The mark of a witnessed birth stays with the birth it belongs to: the earliest.
		if _, err := tx.Exec(`INSERT INTO copies (file_id, network, source, locator, via, sighting, match, born, born_witnessed, first_seen, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (file_id, network, source, locator) DO UPDATE SET via = excluded.via, sighting = excluded.sighting,
				match = excluded.match, born = MIN(COALESCE(excluded.born, born), COALESCE(born, excluded.born)),
				born_witnessed = CASE WHEN excluded.born IS NULL THEN born_witnessed
					WHEN born IS NULL OR excluded.born < born THEN excluded.born_witnessed
					WHEN excluded.born = born THEN MAX(born_witnessed, excluded.born_witnessed) ELSE born_witnessed END,
				first_seen = COALESCE(first_seen, excluded.first_seen), last_seen = excluded.last_seen, gone_at = NULL`,
			fileID, r.Network, s.Source, s.Locator, s.Via, string(raw), string(s.Match), toUnix(s.Born), s.BornWitnessed, now, now); err != nil {
			return err
		}
	}
	for _, g := range r.Gone {
		res, err := tx.Exec(`UPDATE copies SET gone_at = ? WHERE file_id = ? AND network = ? AND source = ? AND locator = ?
			AND gone_at IS NULL`, now, fileID, r.Network, g.Source, g.Locator)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 || g.Source != "" {
			continue
		}
		// Nothing to mark: this may be a link of the user's that was never seen. Its
		// holder's "no" is kept, so that the link counts as checked and the page can say
		// since when nothing is there.
		raw, err := json.Marshal(sdk.Sighting{Locator: g.Locator})
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO copies (file_id, network, source, locator, sighting, match, gone_at)
			SELECT file_id, ?, '', link, ?, '', ? FROM leads WHERE file_id = ? AND link = ?
			ON CONFLICT (file_id, network, source, locator) DO NOTHING`, r.Network, string(raw), now, fileID, g.Locator); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO attempts (file_id, network, at, outcome, reason, message) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (file_id, network) DO UPDATE SET at = excluded.at, outcome = excluded.outcome,
			reason = excluded.reason, message = excluded.message`,
		fileID, r.Network, now, string(r.State.Outcome), string(r.State.Reason), r.State.Message); err != nil {
		return err
	}
	if r.State.Outcome == engine.Found || r.State.Outcome == engine.Nothing {
		var first int64
		var outcome string
		err := tx.QueryRow(`SELECT first_at, outcome FROM spans WHERE file_id = ? AND network = ? ORDER BY first_at DESC LIMIT 1`,
			fileID, r.Network).Scan(&first, &outcome)
		switch {
		case err == nil && outcome == string(r.State.Outcome):
			_, err = tx.Exec(`UPDATE spans SET last_at = MAX(last_at, ?), checks = checks + 1 WHERE file_id = ? AND network = ? AND first_at = ?`,
				now, fileID, r.Network, first)
		case err == nil || errors.Is(err, sql.ErrNoRows):
			_, err = tx.Exec(`INSERT INTO spans (file_id, network, outcome, first_at, last_at, checks) VALUES (?, ?, ?, ?, ?, 1)
				ON CONFLICT (file_id, network, first_at) DO UPDATE SET outcome = excluded.outcome`,
				fileID, r.Network, string(r.State.Outcome), now, now)
		}
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Span is a run of surveys in which a network gave the same evidence about a file.
type Span struct {
	Network string         `json:"network"`
	Outcome engine.Outcome `json:"outcome"` // found or nothing
	FirstAt time.Time      `json:"first_at"`
	LastAt  time.Time      `json:"last_at"`
	Checks  int            `json:"checks"`
}

// Attempt is the latest survey of a file on a network, whatever came of it.
type Attempt struct {
	Network string         `json:"network"`
	At      time.Time      `json:"at"`
	Outcome engine.Outcome `json:"outcome"`
	Reason  sdk.Reason     `json:"reason,omitempty"`
	Message string         `json:"message,omitempty"`
}

// Timeline returns every span of a file, oldest first.
func (l *Ledger) Timeline(fileID string) ([]Span, error) {
	rows, err := l.db.Query(`SELECT network, outcome, first_at, last_at, checks FROM spans WHERE file_id = ? ORDER BY first_at, network`, fileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var spans []Span
	for rows.Next() {
		var s Span
		var first, last int64
		if err := rows.Scan(&s.Network, &s.Outcome, &first, &last, &s.Checks); err != nil {
			return nil, err
		}
		s.FirstAt, s.LastAt = time.Unix(first, 0).UTC(), time.Unix(last, 0).UTC()
		spans = append(spans, s)
	}
	return spans, rows.Err()
}

// Attempts returns the latest survey of a file on each network.
func (l *Ledger) Attempts(fileID string) ([]Attempt, error) {
	rows, err := l.db.Query(`SELECT network, at, outcome, reason, message FROM attempts WHERE file_id = ? ORDER BY network`, fileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var attempts []Attempt
	for rows.Next() {
		var a Attempt
		var at int64
		if err := rows.Scan(&a.Network, &at, &a.Outcome, &a.Reason, &a.Message); err != nil {
			return nil, err
		}
		a.At = time.Unix(at, 0).UTC()
		attempts = append(attempts, a)
	}
	return attempts, rows.Err()
}

// Due returns up to limit files whose latest survey is older than every, longest-waiting
// first; files never surveyed come first of all.
func (l *Ledger) Due(now time.Time, every time.Duration, limit int) ([]string, error) {
	rows, err := l.db.Query(`SELECT f.id FROM files f LEFT JOIN attempts a ON a.file_id = f.id
		GROUP BY f.id HAVING COALESCE(MAX(a.at), 0) <= ? ORDER BY COALESCE(MAX(a.at), 0), f.added_at, f.id LIMIT ?`,
		now.Add(-every).Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// Measure is what the ledger can say about one network across the whole library.
type Measure struct {
	Network string `json:"network"`
	// Asked counts the files the network gave evidence about at least once.
	Asked int `json:"asked"`
	// Remembered counts the files it had at the latest evidence.
	Remembered int `json:"remembered"`
	// Forgotten counts the files it once had and, at the latest evidence, no longer has.
	Forgotten int `json:"forgotten"`
	// KeptDays is the median number of days a forgotten file was seen there, from the
	// first survey that found it to the last one that still did; 0 without a forgotten file.
	KeptDays float64 `json:"kept_days"`
	// OldestBorn is the birth of the oldest copy this network showed of any library file,
	// and OldestLabel the file it belongs to; zero when no copy carried a date.
	// OldestWitnessed says a third party recorded that date; otherwise it is the holder's
	// claim. A copy on hearsay is not among them: it never counts as the file.
	OldestBorn      time.Time `json:"oldest_born,omitzero"`
	OldestLabel     string    `json:"oldest_label,omitempty"`
	OldestWitnessed bool      `json:"oldest_witnessed,omitempty"`
}

// Measures returns one Measure per network that ever gave evidence, ordered by network.
func (l *Ledger) Measures() ([]Measure, error) {
	rows, err := l.db.Query(`SELECT file_id, network, outcome, first_at, last_at FROM spans ORDER BY network, file_id, first_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type history struct {
		everFound          bool
		foundFrom, foundTo int64 // the latest run of "found"
		latest             string
	}
	byNetwork := map[string]map[string]*history{}
	for rows.Next() {
		var file, network, outcome string
		var first, last int64
		if err := rows.Scan(&file, &network, &outcome, &first, &last); err != nil {
			return nil, err
		}
		if byNetwork[network] == nil {
			byNetwork[network] = map[string]*history{}
		}
		h := byNetwork[network][file]
		if h == nil {
			h = &history{}
			byNetwork[network][file] = h
		}
		if outcome == string(engine.Found) {
			h.everFound, h.foundFrom, h.foundTo = true, first, last
		}
		h.latest = outcome
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var measures []Measure
	for network, files := range byNetwork {
		m := Measure{Network: network, Asked: len(files)}
		var kept []float64
		for _, h := range files {
			switch {
			case h.latest == string(engine.Found):
				m.Remembered++
			case h.everFound:
				m.Forgotten++
				kept = append(kept, float64(h.foundTo-h.foundFrom)/86400)
			}
		}
		if len(kept) > 0 {
			sort.Float64s(kept)
			m.KeptDays = kept[len(kept)/2]
			if len(kept)%2 == 0 {
				m.KeptDays = (kept[len(kept)/2-1] + kept[len(kept)/2]) / 2
			}
		}
		var born sql.NullInt64
		var label sql.NullString
		err := l.db.QueryRow(`SELECT c.born, f.label, c.born_witnessed FROM copies c JOIN files f ON f.id = c.file_id
			WHERE c.network = ? AND c.born IS NOT NULL AND c.match IN ('exact', 'probable')
			ORDER BY c.born, c.born_witnessed DESC LIMIT 1`, network).Scan(&born, &label, &m.OldestWitnessed)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		m.OldestBorn, m.OldestLabel = fromUnix(born), label.String
		measures = append(measures, m)
	}
	sort.Slice(measures, func(i, j int) bool { return measures[i].Network < measures[j].Network })
	return measures, nil
}
