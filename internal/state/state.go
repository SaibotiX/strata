// Package state is what network plugins keep between calls and between runs of strata: one
// small, bounded store for each plugin, all in one SQLite file of the user's folder. A
// plugin reaches its own part through its sdk.Host (Load, Store) and no other part.
//
// How much may be kept is not decided here but in internal/host (AdmitKept), which the
// fake host of plugin tests asks too.
package state

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // the SQLite driver, pure Go

	"github.com/SaibotiX/strata/internal/host"
)

// forGood is the moment from which on a time to end counts as none: beyond it a moment no
// longer fits the number it is kept as.
var forGood = time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)

// Store is the open database. It is safe for concurrent use.
type Store struct {
	db *sql.DB
}

// format is the one table. until is in nanoseconds since 1970, and 0 for a value kept for
// good.
const format = `
CREATE TABLE kept (
	plugin TEXT NOT NULL,                -- the id of the network that keeps it
	key    TEXT NOT NULL,
	value  BLOB NOT NULL,
	until  INTEGER NOT NULL,
	PRIMARY KEY (plugin, key)
) STRICT, WITHOUT ROWID;
PRAGMA user_version = 1;
`

// Open opens the store at path, creating it when it does not exist.
func Open(path string) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open what the networks keep: %w", err)
	}
	dsn := url.URL{Scheme: "file", Path: abs, RawQuery: "_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)" +
		"&_pragma=busy_timeout(5000)&_txlock=immediate"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, fmt.Errorf("cannot open what the networks keep: %w", err)
	}
	db.SetMaxOpenConns(1) // SQLite has one writer; one connection keeps every statement in order
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		db.Close()
		return nil, fmt.Errorf("cannot read what the networks keep at %s: %w", path, err)
	}
	switch {
	case version > 1:
		db.Close()
		return nil, fmt.Errorf("what the networks keep at %s was written by a newer strata (format %d, this one reads 1)", path, version)
	case version == 0:
		if _, err := db.Exec(format); err != nil {
			db.Close()
			return nil, fmt.Errorf("cannot set up what the networks keep at %s: %w", path, err)
		}
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Drop empties what one plugin keeps.
func (s *Store) Drop(plugin string) error {
	_, err := s.db.Exec(`DELETE FROM kept WHERE plugin = ?`, plugin)
	return err
}

// Kept is the part of a Store that belongs to one plugin, on that plugin's clock.
type Kept struct {
	store  *Store
	plugin string
	now    func() time.Time
}

// For returns what one plugin keeps. now is the clock its values end by.
func (s *Store) For(plugin string, now func() time.Time) *Kept {
	return &Kept{store: s, plugin: plugin, now: now}
}

// Count returns how many keys of this plugin begin with prefix and have not passed their
// time. A plugin cannot list its keys; this is for strata itself, which tells the user how
// much of one kind a network keeps.
func (k *Kept) Count(prefix string) (int, error) {
	var count int
	err := k.store.db.QueryRow(`SELECT COUNT(*) FROM kept WHERE plugin = ? AND substr(key, 1, length(?)) = ? AND (until = 0 OR until > ?)`,
		k.plugin, prefix, prefix, k.now().UnixNano()).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("what the %s plugin keeps could not be read: %w", k.plugin, err)
	}
	return count, nil
}

// Forget removes every key of this plugin that begins with prefix, and leaves its other
// keys as they are.
func (k *Kept) Forget(prefix string) error {
	if _, err := k.store.db.Exec(`DELETE FROM kept WHERE plugin = ? AND substr(key, 1, length(?)) = ?`, k.plugin, prefix, prefix); err != nil {
		return fmt.Errorf("what the %s plugin keeps could not be emptied: %w", k.plugin, err)
	}
	return nil
}

// Load returns what is kept under key, and nil where nothing is or its time has passed.
func (k *Kept) Load(key string) ([]byte, error) {
	var value []byte
	var until int64
	err := k.store.db.QueryRow(`SELECT value, until FROM kept WHERE plugin = ? AND key = ?`, k.plugin, key).Scan(&value, &until)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("what the %s plugin keeps could not be read: %w", k.plugin, err)
	case until != 0 && !host.KeptLasts(time.Unix(0, until), k.now()):
		return nil, nil
	}
	return value, nil
}

// Store keeps value under key until a moment, or for good at the zero time. An empty value
// or a moment that has passed removes the key. What host.AdmitKept refuses is not kept, and what was
// there stays.
func (k *Kept) Store(key string, value []byte, until time.Time) error {
	_, err := k.keep(key, value, until, false)
	return err
}

// Claim keeps value under key as Store does, but only where nothing is kept there that has
// not passed its time, and says whether it did. One transaction holds the look and the
// write, and the store has one writer: of two claims of one key, one is told true.
func (k *Kept) Claim(key string, value []byte, until time.Time) (bool, error) {
	if len(value) == 0 || !host.KeptLasts(until, k.now()) {
		return false, fmt.Errorf("the %s plugin claimed %q with nothing to keep there, or until a moment that has passed", k.plugin, key)
	}
	return k.keep(key, value, until, true)
}

// keep is Store, and with claim set Claim: it then leaves what lies under key and has not
// passed its time, and says false.
func (k *Kept) keep(key string, value []byte, until time.Time, claim bool) (bool, error) {
	fail := func(err error) (bool, error) {
		return false, fmt.Errorf("the %s plugin could not keep %q: %w", k.plugin, key, err)
	}
	now := k.now()
	tx, err := k.store.db.Begin()
	if err != nil {
		return fail(err)
	}
	defer tx.Rollback()
	// What has passed its time goes first: it must not count against what may be kept.
	// With it goes what lay under the key, unless the key is being claimed.
	if _, err := tx.Exec(`DELETE FROM kept WHERE plugin = ? AND ((until != 0 AND until <= ?) OR (key = ? AND ?))`,
		k.plugin, now.UnixNano(), key, !claim); err != nil {
		return fail(err)
	}
	if claim {
		var held int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM kept WHERE plugin = ? AND key = ?`, k.plugin, key).Scan(&held); err != nil {
			return fail(err)
		}
		if held > 0 {
			return false, tx.Commit() // somebody holds it; what had passed its time is cleared all the same
		}
	}
	if len(value) > 0 && host.KeptLasts(until, now) {
		var entries int
		var bytes int64
		if err := tx.QueryRow(`SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(key AS BLOB)) + LENGTH(value)), 0) FROM kept WHERE plugin = ?`,
			k.plugin).Scan(&entries, &bytes); err != nil {
			return fail(err)
		}
		if err := host.AdmitKept(key, value, entries, bytes); err != nil {
			return false, err // the plugin's own fault, in words it can pass on; nothing was changed
		}
		ends := int64(0)
		if !until.IsZero() && until.Before(forGood) {
			ends = until.UnixNano()
		}
		if _, err := tx.Exec(`INSERT INTO kept (plugin, key, value, until) VALUES (?, ?, ?, ?)`, k.plugin, key, value, ends); err != nil {
			return fail(err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fail(err)
	}
	return true, nil
}
