// Package config owns the one folder that holds everything strata knows about its user:
// config.json (written by the interface, readable by people), secrets.json (logins, private to
// the user), and the session token that lets only this user's browser in.
package config

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// Config is the content of config.json. The zero value of every field is its default, so an
// empty file and a missing file both mean "all defaults".
type Config struct {
	// Listen is the loopback address the local service binds to.
	Listen string `json:"listen,omitempty"`
	// RecheckDays is how often each library file is surveyed again; 0 switches rechecks off.
	RecheckDays *int `json:"recheck_days,omitempty"`
	// Theme names a CSS file in the themes folder; empty means the built-in look.
	Theme string `json:"theme,omitempty"`
	// Networks holds the user's choices per network id.
	Networks map[string]Network `json:"networks,omitempty"`
}

// Network is what the user chose for one network.
type Network struct {
	// Off is the opt-out: a network is asked unless the user switched it off.
	Off bool `json:"off,omitempty"`
	// Settings are the non-secret values of the network's settings form.
	Settings map[string]string `json:"settings,omitempty"`
	// Sources are the rows the user added, and the user's changes to rows a plugin
	// ships by default: a row here with the id of a default row overrides it.
	Sources []Source `json:"sources,omitempty"`
}

// Source is one row of a network: one server, indexer or hub it is asked through.
type Source struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
	// Off switches the row off without forgetting it.
	Off bool `json:"off,omitempty"`
	// Settings are the non-secret values of the row.
	Settings map[string]string `json:"settings,omitempty"`
}

// SecretKey is the key under which a secret field is stored: the field's own key for a
// network's field, and the row id with the field's key for a row's.
func SecretKey(sourceID, field string) string {
	if sourceID == "" {
		return field
	}
	return sourceID + "/" + field
}

const (
	DefaultListen      = "127.0.0.1:7872"
	DefaultRecheckDays = 7
)

// ListenAddr returns the address to bind to, falling back to the default.
func (c Config) ListenAddr() string {
	if c.Listen == "" {
		return DefaultListen
	}
	return c.Listen
}

// Recheck returns the recheck rhythm in days, falling back to the default.
func (c Config) Recheck() int {
	if c.RecheckDays == nil {
		return DefaultRecheckDays
	}
	return *c.RecheckDays
}

func (c Config) validate() error {
	host, _, err := net.SplitHostPort(c.ListenAddr())
	if err != nil {
		return fmt.Errorf("listen %q is not an address like 127.0.0.1:7872", c.Listen)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("listen %q is not on this computer: strata only listens on 127.0.0.1", c.Listen)
	}
	if c.Recheck() < 0 {
		return fmt.Errorf("recheck_days %d is negative: use 0 to switch rechecks off", c.Recheck())
	}
	if c.Theme != "" && (c.Theme != filepath.Base(c.Theme) || strings.HasPrefix(c.Theme, ".")) {
		return fmt.Errorf("theme %q must be a plain file name inside the themes folder", c.Theme)
	}
	return nil
}

func (c Config) clone() Config {
	if c.RecheckDays != nil {
		days := *c.RecheckDays
		c.RecheckDays = &days
	}
	networks := make(map[string]Network, len(c.Networks))
	for id, n := range c.Networks {
		n.Settings = maps.Clone(n.Settings)
		n.Sources = slices.Clone(n.Sources)
		for i := range n.Sources {
			n.Sources[i].Settings = maps.Clone(n.Sources[i].Settings)
		}
		networks[id] = n
	}
	c.Networks = networks
	return c
}

// DefaultDir returns the folder strata uses when none is given: $STRATA_DIR, or "strata"
// inside the user's configuration folder.
func DefaultDir() (string, error) {
	if dir := os.Getenv("STRATA_DIR"); dir != "" {
		return dir, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("cannot find your configuration folder (set STRATA_DIR): %w", err)
	}
	return filepath.Join(base, "strata"), nil
}

// Store reads and writes the folder. It is safe for concurrent use.
type Store struct {
	dir     string
	mu      sync.Mutex
	config  Config
	secrets map[string]map[string]string // network id -> setting key -> value
	token   string
}

const (
	configFile  = "config.json"
	secretsFile = "secrets.json"
	tokenFile   = "token"
)

// Open loads the folder, creating it (private to the user) with defaults when it is new.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("cannot create the strata folder: %w", err)
	}
	s := &Store{dir: dir, secrets: map[string]map[string]string{}}
	if err := readJSON(s.Path(configFile), &s.config); err != nil {
		return nil, err
	}
	if err := s.config.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", s.Path(configFile), err)
	}
	if err := readJSON(s.Path(secretsFile), &s.secrets); err != nil {
		return nil, err
	}
	token, err := os.ReadFile(s.Path(tokenFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, fmt.Errorf("cannot create a session token: %w", err)
		}
		s.token = hex.EncodeToString(raw)
		if err := writeFile(s.Path(tokenFile), []byte(s.token)); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, fmt.Errorf("cannot read the session token: %w", err)
	default:
		s.token = strings.TrimSpace(string(token))
	}
	return s, nil
}

// Dir returns the folder this store manages.
func (s *Store) Dir() string { return s.dir }

// Path returns the path of a file or folder inside the strata folder.
func (s *Store) Path(name string) string { return filepath.Join(s.dir, name) }

// Token returns the session token that admits the user's browser and command line.
func (s *Store) Token() string { return s.token }

// Config returns a copy of the current configuration.
func (s *Store) Config() Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.config.clone()
}

// Update changes the configuration and saves it. If change or validation fails, nothing is
// changed, in memory or on disk. change runs while the store is locked: it must not call
// the store itself.
func (s *Store) Update(change func(*Config) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.config.clone()
	if err := change(&next); err != nil {
		return err
	}
	if err := next.validate(); err != nil {
		return err
	}
	if err := writeJSON(s.Path(configFile), next); err != nil {
		return err
	}
	s.config = next
	return nil
}

// Secrets returns a copy of the secret settings of one network.
func (s *Store) Secrets(network string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.secrets[network])
}

// SetSecret stores one secret setting of a network under a key made by SecretKey; an empty
// value forgets it.
func (s *Store) SetSecret(network, key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]map[string]string, len(s.secrets))
	for id, values := range s.secrets {
		next[id] = maps.Clone(values)
	}
	if value == "" {
		delete(next[network], key)
		if len(next[network]) == 0 {
			delete(next, network)
		}
	} else {
		if next[network] == nil {
			next[network] = map[string]string{}
		}
		next[network][key] = value
	}
	if err := writeJSON(s.Path(secretsFile), next); err != nil {
		return err
	}
	s.secrets = next
	return nil
}

// readJSON fills into from a JSON file. A missing file leaves into untouched. Unknown fields
// are errors, so a typo in a hand-edited file is reported instead of silently ignored.
func readJSON(path string, into any) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot read %s: %w", path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("%s is not valid: %w", path, err)
	}
	return nil
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("cannot encode %s: %w", path, err)
	}
	return writeFile(path, append(data, '\n'))
}

// writeFile replaces path atomically with a file only the user can read: a crash leaves
// either the old or the new content, never a torn file.
func writeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("cannot write %s: %w", path, err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("cannot write %s: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("cannot write %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("cannot write %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("cannot write %s: %w", path, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("cannot write %s: %w", path, err)
	}
	return nil
}
