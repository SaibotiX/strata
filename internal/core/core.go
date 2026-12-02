// Package core is strata's composition root: it wires configuration, plugins, engine and
// ledger together and offers the use cases that both faces, the web interface and the
// command line, call. It holds no protocol knowledge and no presentation.
package core

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/SaibotiX/strata/internal/config"
	"github.com/SaibotiX/strata/internal/engine"
	"github.com/SaibotiX/strata/internal/host"
	"github.com/SaibotiX/strata/internal/ledger"
	"github.com/SaibotiX/strata/internal/passport"
	"github.com/SaibotiX/strata/internal/state"
	"github.com/SaibotiX/strata/internal/wasmhost"
	"github.com/SaibotiX/strata/sdk"
)

// home is where strata is published. It is the module path from go.mod, written as a web
// address.
const home = "https://github.com/SaibotiX/strata"

// Options configure a Core.
type Options struct {
	// Dir is the folder that holds everything strata knows.
	Dir string
	// Plugins are the networks linked into the program.
	Plugins []sdk.Plugin
	// Version is strata's own version, used to name itself to the services it asks.
	Version string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Host, when set, may adjust how plugins reach the world. Tests use it; a privacy
	// transport would too.
	Host func(host.Options) host.Options
}

// Core is strata without a face. It is safe for concurrent use.
type Core struct {
	opts   Options
	store  *config.Store
	ledger *ledger.Ledger
	state  *state.Store // what each network keeps between calls
	now    func() time.Time

	// life ends when the Core closes; every survey runs under it.
	life    context.Context
	end     context.CancelFunc
	surveys sync.WaitGroup

	mu        sync.Mutex
	networks  map[string]*network
	running   map[string]*remembered // surveys kept for replay, by question
	paced     map[string][]time.Time // network id -> unattended surveys of the last hour
	problems  []string               // faults that happened with no caller to return them to
	wasm      *wasmhost.Runtime      // the sandbox for community plugins; nil until one is needed
	community map[string]*installed  // network id -> the plugin file behind it
	tried     map[string]time.Time   // file id -> when the scheduler last surveyed it
	held      map[[2]string]bool     // file id and claim -> whether the claim states the file's pieces
}

// network is one registered network.
type network struct {
	plugin sdk.Plugin
	host   *host.Host

	mu   sync.Mutex
	open sdk.Network // nil until first asked, and again after its settings changed
}

// Open starts a Core over the folder in opts.Dir.
func Open(opts Options) (*Core, error) {
	store, err := config.Open(opts.Dir)
	if err != nil {
		return nil, err
	}
	book, err := ledger.Open(filepath.Join(opts.Dir, "strata.db"))
	if err != nil {
		return nil, err
	}
	kept, err := state.Open(filepath.Join(opts.Dir, "state.db"))
	if err != nil {
		book.Close()
		return nil, err
	}
	c := &Core{
		opts: opts, store: store, ledger: book, state: kept, now: opts.Now,
		networks: map[string]*network{}, running: map[string]*remembered{},
		paced: map[string][]time.Time{}, community: map[string]*installed{},
		tried: map[string]time.Time{}, held: map[[2]string]bool{},
	}
	if c.now == nil {
		c.now = time.Now
	}
	c.life, c.end = context.WithCancel(context.Background())
	for _, p := range opts.Plugins {
		if err := c.register(p); err != nil {
			c.Close()
			return nil, err
		}
	}
	c.loadInstalled(c.life)
	return c, nil
}

// register adds a network. A plugin with a broken manifest is refused here, not when it is
// first asked.
func (c *Core) register(p sdk.Plugin) error {
	id := p.Manifest.ID
	if err := p.Validate(); err != nil {
		return fmt.Errorf("the plugin %q cannot be used:\n%w", id, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, taken := c.networks[id]; taken {
		return fmt.Errorf("two plugins both call themselves %q", id)
	}
	// A name is told apart by its scheme and profile alone, in the ledger and where a copy
	// is judged: no two namers may share them, and none may take a scheme of the core's.
	for _, namer := range p.Namers {
		for _, pure := range passport.Pure() {
			if pure.Scheme() == namer.Scheme {
				return fmt.Errorf("the plugin %q cannot be used: it brings a namer for %q, which strata computes itself", id, namer.Scheme)
			}
		}
		for _, other := range c.networks {
			for _, theirs := range other.plugin.Namers {
				if theirs.Scheme == namer.Scheme && theirs.Profile == namer.Profile {
					return fmt.Errorf("the plugin %q cannot be used: %q already brings the namer %s/%s",
						id, other.plugin.Manifest.ID, namer.Scheme, namer.Profile)
				}
			}
		}
	}
	opts := host.Options{
		Manifest: p.Manifest,
		Settings: func() sdk.Settings { return c.settingsFor(id) },
		Now:      c.now,
		// The form public services ask of a program: its name, its version and, in
		// brackets, where it is published (RFC 9110, section 10.1.5).
		UserAgent: "strata/" + c.opts.Version + " (" + home + ")",
		State:     c.state.For(id, c.now),
	}
	if c.opts.Host != nil {
		opts = c.opts.Host(opts)
	}
	h, err := host.New(opts)
	if err != nil {
		return fmt.Errorf("the plugin %q cannot be used: %w", id, err)
	}
	c.networks[id] = &network{plugin: p, host: h}
	return nil
}

// Close ends every survey and session and closes the ledger and what the networks keep.
func (c *Core) Close() error {
	c.end()
	c.surveys.Wait()
	c.mu.Lock()
	networks := c.networks
	c.networks = map[string]*network{}
	c.mu.Unlock()
	for _, n := range networks {
		n.reset()
		n.host.Close()
	}
	c.mu.Lock()
	sandbox := c.wasm
	c.wasm = nil
	c.mu.Unlock()
	if sandbox != nil {
		sandbox.Close(context.Background()) // frees every compiled plugin with it
	}
	return errors.Join(c.ledger.Close(), c.state.Close())
}

// Token returns the session token that admits the user's browser and command line.
func (c *Core) Token() string { return c.store.Token() }

// Config returns the current configuration.
func (c *Core) Config() config.Config { return c.store.Config() }

// network returns a registered network.
func (c *Core) network(id string) (*network, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.networks[id]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrNoNetwork, id)
	}
	return n, nil
}

// all returns every registered network, oldest first, the order in which layers lie.
func (c *Core) all() []*network {
	c.mu.Lock()
	defer c.mu.Unlock()
	list := make([]*network, 0, len(c.networks))
	for _, n := range c.networks {
		list = append(list, n)
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i].plugin.Manifest, list[j].plugin.Manifest
		if a.Born != b.Born {
			return a.Born < b.Born
		}
		return a.ID < b.ID
	})
	return list
}

// session returns the open network, opening it on first use.
func (n *network) session() (sdk.Network, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.open == nil {
		opened, err := n.plugin.Open(n.host)
		if err != nil {
			return nil, err
		}
		n.open = opened
	}
	return n.open, nil
}

// reset closes the open network; the next question opens it again with current settings.
func (n *network) reset() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.open != nil {
		n.open.Close() // a session that fails to close has nothing left to release
		n.open = nil
	}
}

// Survey is a survey started by the Core.
type Survey struct {
	*engine.Survey
	settled chan struct{}
}

// Settled is closed once the survey has ended and everything that follows from it is done:
// for a survey of a library file, once its answers are booked in the ledger.
func (s *Survey) Settled() <-chan struct{} { return s.settled }

// remembered is a survey kept for a while so that a reloaded tab does not ask again.
type remembered struct {
	survey  *Survey
	started time.Time
	// stale says the question changed while the survey ran: a link was given or taken
	// back, a setting changed. Whoever joins it still sees it; it is not kept for replay,
	// and whoever asks anew gets a new survey once this one has ended.
	stale bool
}

// Configure changes the settings that belong to strata as a whole, not to one network.
func (c *Core) Configure(change func(*config.Config)) error {
	return c.store.Update(func(cfg *config.Config) error {
		change(cfg)
		return nil
	})
}

// Dir returns the folder that holds everything strata knows.
func (c *Core) Dir() string { return c.store.Dir() }
