package host

import (
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/SaibotiX/strata/sdk"
)

// What a plugin may keep between calls (sdk.Host.Store) is decided here, as what it may
// reach is: internal/state, which keeps it, and the fake host of sdk/sdktest ask these
// functions, so a plugin that keeps more than strata lets it fails in its tests.

// AdmitKept decides whether a plugin may keep value under key, beside what it keeps
// already: entries other keys, which with their values take up bytes. The error is the one
// the plugin gets. An empty value is not asked about: it removes the key.
func AdmitKept(key string, value []byte, entries int, bytes int64) error {
	switch {
	case key == "" || len(key) > sdk.StoreKeyLimit || !utf8.ValidString(key):
		return fmt.Errorf("a key to keep something under is 1 to %d bytes of text, not %d bytes", sdk.StoreKeyLimit, len(key))
	case len(value) > sdk.StoreValueLimit:
		return fmt.Errorf("a plugin keeps at most %d bytes under one key, not %d", sdk.StoreValueLimit, len(value))
	case entries >= sdk.StoreEntries:
		return fmt.Errorf("the plugin already keeps %d keys, which is all it may", entries)
	case bytes+KeptSize(key, value) > sdk.StoreLimit:
		return fmt.Errorf("the plugin already keeps %d bytes, and with %d more it would pass the %d it may", bytes, KeptSize(key, value), sdk.StoreLimit)
	}
	return nil
}

// KeptSize is what one key with its value counts for against sdk.StoreLimit.
func KeptSize(key string, value []byte) int64 { return int64(len(key) + len(value)) }

// KeptLasts reports whether a value kept until a moment is still there at now. The zero
// time keeps a value for good.
func KeptLasts(until, now time.Time) bool { return until.IsZero() || until.After(now) }
