package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/SaibotiX/strata/internal/host"
	"github.com/SaibotiX/strata/internal/wasmhost"
	"github.com/SaibotiX/strata/sdk"
)

// MaxPluginSize is the largest plugin file strata accepts.
const MaxPluginSize = 64 << 20

// installed is a community plugin: a WebAssembly file the user approved.
type installed struct {
	module *wasmhost.Module
	hash   string
}

// approval is what is stored beside a plugin file: the manifest the user agreed to, pinned
// to the exact file by its SHA-256. A file that no longer matches is not run.
type approval struct {
	Hash     string       `json:"hash"`
	Manifest sdk.Manifest `json:"manifest"`
}

// Offer is a plugin file put before the user for approval.
type Offer struct {
	// Hash is the SHA-256 of the file: its identity.
	Hash     string       `json:"hash"`
	Manifest sdk.Manifest `json:"manifest"`
	// Grants says in plain words whom the plugin may contact. It is built from the
	// manifest's Reach, which strata enforces, not from the plugin's own description.
	Grants []string `json:"grants"`
	// Replaces names the installed plugin this file would take the place of, together
	// with that plugin's saved settings and logins; empty for a new network.
	Replaces string `json:"replaces,omitempty"`
}

func (c *Core) pluginDir() string { return filepath.Join(c.store.Dir(), "plugins") }

// sandbox returns the WebAssembly runtime, starting it on first use.
func (c *Core) sandbox(ctx context.Context) (*wasmhost.Runtime, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.wasm == nil {
		rt, err := wasmhost.New(ctx, filepath.Join(c.store.Dir(), "cache"))
		if err != nil {
			return nil, err
		}
		c.wasm = rt
	}
	return c.wasm, nil
}

// loadInstalled registers every approved plugin in the plugins folder. A plugin that cannot
// be loaded is reported and skipped: one broken file must not keep strata from starting.
func (c *Core) loadInstalled(ctx context.Context) {
	records, _ := filepath.Glob(filepath.Join(c.pluginDir(), "*.json"))
	for _, record := range records {
		if err := c.loadOne(ctx, record); err != nil {
			c.problem(fmt.Errorf("the plugin in %s was not loaded: %w", filepath.Base(record), err))
		}
	}
}

func (c *Core) loadOne(ctx context.Context, record string) error {
	raw, err := os.ReadFile(record)
	if err != nil {
		return err
	}
	var a approval
	if err := json.Unmarshal(raw, &a); err != nil {
		return fmt.Errorf("its approval cannot be read: %v", err)
	}
	wasm, err := os.ReadFile(strings.TrimSuffix(record, ".json") + ".wasm")
	if err != nil {
		return err
	}
	if hashOf(wasm) != a.Hash {
		return errors.New("the file changed since you approved it; add it again to approve the new one")
	}
	rt, err := c.sandbox(ctx)
	if err != nil {
		return err
	}
	module, err := rt.Load(ctx, wasm)
	if err != nil {
		return err
	}
	if err := c.register(module.Plugin(a.Manifest)); err != nil {
		module.Close(ctx)
		return err
	}
	c.mu.Lock()
	c.community[a.Manifest.ID] = &installed{module: module, hash: a.Hash}
	c.mu.Unlock()
	return nil
}

func hashOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// InspectPlugin looks at a plugin file without installing it: it runs the file once, with
// no capabilities, to read its manifest, and says what approving it would allow.
func (c *Core) InspectPlugin(ctx context.Context, wasm []byte) (Offer, error) {
	offer, module, err := c.inspect(ctx, wasm)
	if module != nil {
		module.Close(ctx)
	}
	return offer, err
}

func (c *Core) inspect(ctx context.Context, wasm []byte) (Offer, *wasmhost.Module, error) {
	if len(wasm) > MaxPluginSize {
		return Offer{}, nil, fmt.Errorf("%w: a plugin file can be at most %d MB", ErrInvalid, MaxPluginSize>>20)
	}
	rt, err := c.sandbox(ctx)
	if err != nil {
		return Offer{}, nil, err
	}
	module, err := rt.Load(ctx, wasm)
	if err != nil {
		return Offer{}, nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	manifest, err := module.Describe(ctx)
	if err == nil {
		err = manifest.Validate()
	}
	if err != nil {
		module.Close(ctx)
		return Offer{}, nil, fmt.Errorf("%w: this plugin cannot be used: %v", ErrInvalid, err)
	}
	offer := Offer{Hash: hashOf(wasm), Manifest: manifest, Grants: grants(manifest)}
	c.mu.Lock()
	existing, taken := c.networks[manifest.ID]
	_, isCommunity := c.community[manifest.ID]
	c.mu.Unlock()
	switch {
	case taken && !isCommunity:
		module.Close(ctx)
		return Offer{}, nil, fmt.Errorf("%w: strata already has a built-in network called %q; a plugin cannot take its place",
			ErrInvalid, existing.plugin.Manifest.Name)
	case taken:
		offer.Replaces = existing.plugin.Manifest.Name + " " + existing.plugin.Manifest.Version
	}
	return offer, module, nil
}

// grants says in plain words whom a manifest's Reach lets a plugin contact.
func grants(m sdk.Manifest) []string {
	out := []string{}
	for _, entry := range m.Reach {
		rule, err := sdk.ParseReach(entry)
		if err != nil {
			continue
		}
		port := ""
		if rule.Port != 0 {
			port = ", on port " + strconv.Itoa(rule.Port)
		}
		if rule.Packets {
			// Packets need nobody's consent to arrive, and no connection shows that they
			// did: the user is told the kind, and that strata does not become a member
			// that others ask.
			port += ", with single packets (UDP) and no connection: it hears only whom it wrote to"
		}
		switch rule.Kind {
		case sdk.ReachPublic:
			out = append(out, "Any computer on the internet"+port+".")
		case sdk.ReachHost:
			out = append(out, "The server "+rule.Host+port+".")
		case sdk.ReachLocal:
			out = append(out, "A program on this computer"+port+".")
		case sdk.ReachText:
			out = append(out, "Nobody more, but it may look up the text records \""+rule.Label+"\" that a name on the internet publishes.")
		case sdk.ReachSetting:
			label := rule.Field
			fields := m.Settings
			if kind, ok := m.Kind(rule.SourceKind); ok {
				fields = kind.Fields
			}
			for _, f := range fields {
				if f.Key == rule.Field {
					label = f.Label
				}
			}
			line := "The address you enter as \"" + label + "\", wherever it is" + port + "."
			if filled := filledIn(m, rule); len(filled) > 0 {
				line += " It comes filled in with " + strings.Join(filled, ", ") + ", which must be out on the internet."
			}
			out = append(out, line)
		}
	}
	if len(out) == 0 {
		out = append(out, "Nobody: it cannot contact anyone.")
	}
	return out
}

// filledIn lists the hosts a manifest itself puts into the settings field a reach rule
// names: the user should see them before approving, since they are contacted unasked.
func filledIn(m sdk.Manifest, rule sdk.ReachRule) []string {
	seen := map[string]bool{}
	add := func(value string) {
		if named := host.Named(value); named != "" {
			seen[named] = true
		}
	}
	fields := m.Settings
	kind, isKind := m.Kind(rule.SourceKind)
	if isKind {
		fields = kind.Fields
		for _, row := range kind.Defaults {
			add(row.Values[rule.Field])
		}
	}
	for _, f := range fields {
		if f.Key == rule.Field {
			add(f.Default)
		}
	}
	hosts := make([]string, 0, len(seen))
	for named := range seen {
		hosts = append(hosts, named)
	}
	sort.Strings(hosts)
	return hosts
}

// InstallPlugin installs a plugin file the user approved. approved must be the Hash of the
// Offer the user saw: a different file is refused.
func (c *Core) InstallPlugin(ctx context.Context, wasm []byte, approved string) (NetworkView, error) {
	offer, module, err := c.inspect(ctx, wasm)
	if err != nil {
		return NetworkView{}, err
	}
	if offer.Hash != approved {
		module.Close(ctx)
		return NetworkView{}, fmt.Errorf("%w: this is not the file that was approved", ErrInvalid)
	}
	id := offer.Manifest.ID
	if err := os.MkdirAll(c.pluginDir(), 0o700); err != nil {
		module.Close(ctx)
		return NetworkView{}, err
	}
	record, err := json.MarshalIndent(approval{Hash: offer.Hash, Manifest: offer.Manifest}, "", "  ")
	if err == nil {
		err = os.WriteFile(filepath.Join(c.pluginDir(), id+".wasm"), wasm, 0o600)
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(c.pluginDir(), id+".json"), record, 0o600)
	}
	if err != nil {
		module.Close(ctx)
		return NetworkView{}, fmt.Errorf("the plugin could not be saved: %w", err)
	}
	c.unregister(ctx, id)
	if err := c.register(module.Plugin(offer.Manifest)); err != nil {
		module.Close(ctx)
		return NetworkView{}, err
	}
	c.mu.Lock()
	c.community[id] = &installed{module: module, hash: offer.Hash}
	c.mu.Unlock()
	c.forget()
	return c.Network(id)
}

// RemovePlugin removes an installed plugin. Its saved settings stay, in case it returns.
// What it kept between calls is emptied: an identity or a trusted certificate must not
// pass to whatever file comes later under the same id.
func (c *Core) RemovePlugin(ctx context.Context, id string) error {
	c.mu.Lock()
	_, isCommunity := c.community[id]
	c.mu.Unlock()
	if !isCommunity {
		if _, err := c.network(id); err != nil {
			return err
		}
		return fmt.Errorf("%w: a built-in network cannot be removed, only switched off", ErrInvalid)
	}
	for _, ext := range []string{".json", ".wasm"} {
		if err := os.Remove(filepath.Join(c.pluginDir(), id+ext)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	c.unregister(ctx, id)
	c.forget()
	if err := c.state.Drop(id); err != nil {
		return fmt.Errorf("the plugin is removed, but what it kept could not be emptied: %w", err)
	}
	return nil
}

// unregister takes a community plugin out of service.
func (c *Core) unregister(ctx context.Context, id string) {
	c.mu.Lock()
	n := c.networks[id]
	old := c.community[id]
	if old != nil {
		delete(c.networks, id)
		delete(c.community, id)
	}
	c.mu.Unlock()
	if old == nil {
		return
	}
	n.reset()
	n.host.Close()
	old.module.Close(ctx)
}
