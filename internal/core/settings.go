package core

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/internal/config"
	"github.com/SaibotiX/strata/internal/host"
	"github.com/SaibotiX/strata/sdk"
)

// row is one source row as it stands now: the plugin's default or the user's own, with
// defaults and secrets filled in.
type row struct {
	sdk.Source
	off      bool
	builtIn  bool // shipped by the plugin: it can be switched off, not removed
	complete bool // every required field has a value
	kind     sdk.SourceKind
}

// rows returns every row of a network: the plugin's default rows with the user's changes
// applied, then the rows the user added, in the order of the manifest's kinds.
func rows(m sdk.Manifest, cfg config.Network, secrets map[string]string) []row {
	changed := map[string]config.Source{}
	for _, s := range cfg.Sources {
		changed[s.ID] = s
	}
	var out []row
	for _, kind := range m.Sources {
		builtIn := map[string]bool{}
		build := func(id, name string, off bool, plugin, user map[string]string, isBuiltIn bool) {
			r := row{Source: sdk.Source{ID: id, Kind: kind.Kind, Name: name, Values: map[string]string{}},
				off: off, builtIn: isBuiltIn, complete: true, kind: kind}
			for _, f := range kind.Fields {
				value := f.Default
				if v, ok := plugin[f.Key]; ok {
					value = v
				}
				if v, ok := user[f.Key]; ok {
					value = v
				}
				if f.Kind == sdk.Secret {
					value = secrets[config.SecretKey(id, f.Key)]
				}
				if value != "" {
					r.Values[f.Key] = value
				} else if f.Required {
					r.complete = false
				}
			}
			out = append(out, r)
		}
		for _, d := range kind.Defaults {
			builtIn[d.ID] = true
			user, touched := changed[d.ID]
			off := d.Off // as the plugin ships it, until the user decides otherwise
			if touched {
				off = user.Off
			}
			build(d.ID, d.Name, off, d.Values, user.Settings, true)
		}
		for _, s := range cfg.Sources {
			if s.Kind == kind.Kind && !builtIn[s.ID] {
				name := s.Name
				if name == "" && len(kind.Fields) > 0 {
					name = s.Settings[kind.Fields[0].Key]
				}
				if name == "" {
					name = kind.Name
				}
				build(s.ID, name, s.Off, nil, s.Settings, false)
			}
		}
	}
	return out
}

// values returns the network's own fields, defaults and secrets filled in, and what is
// missing among the required ones.
func values(m sdk.Manifest, cfg config.Network, secrets map[string]string) (map[string]string, []string) {
	out := map[string]string{}
	var missing []string
	for _, f := range m.Settings {
		value := f.Default
		if v, ok := cfg.Settings[f.Key]; ok {
			value = v
		}
		if f.Kind == sdk.Secret {
			value = secrets[config.SecretKey("", f.Key)]
		}
		if value != "" {
			out[f.Key] = value
		} else if f.Required {
			missing = append(missing, f.Label)
		}
	}
	return out, missing
}

// settingsFor returns what a plugin sees: its fields and the rows that are switched on and
// complete.
func (c *Core) settingsFor(id string) sdk.Settings {
	n, err := c.network(id)
	if err != nil {
		return sdk.Settings{}
	}
	cfg, secrets := c.store.Config().Networks[id], c.store.Secrets(id)
	own, _ := values(n.plugin.Manifest, cfg, secrets)
	s := sdk.Settings{Values: own}
	for _, r := range rows(n.plugin.Manifest, cfg, secrets) {
		if !r.off && r.complete {
			s.Sources = append(s.Sources, r.Source)
		}
	}
	return s
}

// readiness says whether a network can be asked now and, if not, what a person must do.
func readiness(m sdk.Manifest, cfg config.Network, secrets map[string]string) (ready bool, missing string) {
	if _, lacking := values(m, cfg, secrets); len(lacking) > 0 {
		return false, "Fill in: " + strings.Join(lacking, ", ") + "."
	}
	all := rows(m, cfg, secrets)
	if m.NeedsSource {
		if missing := lacking(all, m.Sources...); missing != "" {
			return false, missing
		}
	}
	for _, kind := range m.Sources {
		if !kind.Required {
			continue
		}
		if missing := lacking(all, kind); missing != "" {
			return false, missing
		}
	}
	return true, ""
}

// lacking says what a person must do while no row of these kinds can be asked, and "" when
// one can. The kinds' names are quoted as the plugin writes them: they may be proper names.
func lacking(all []row, kinds ...sdk.SourceKind) string {
	of, names := map[string]bool{}, []string(nil)
	for _, kind := range kinds {
		of[kind.Kind], names = true, append(names, kind.Name)
	}
	usable, present, waiting := false, false, false
	for _, r := range all {
		switch {
		case !of[r.Kind]:
		case r.off:
			waiting = true
		default:
			present = true
			usable = usable || r.complete
		}
	}
	what := strings.Join(names, " or ") + "."
	switch {
	case usable:
		return ""
	case present:
		return "To ask here, finish setting up: " + what
	case waiting:
		return "To ask here, switch on: " + what
	}
	return "To ask here, add: " + what
}

// NetworkView is a network as a face shows it. It never contains a secret, only whether
// one is stored.
type NetworkView struct {
	Manifest  sdk.Manifest      `json:"manifest"`
	Off       bool              `json:"off"`
	Ready     bool              `json:"ready"`
	Missing   string            `json:"missing,omitempty"`
	Values    map[string]string `json:"values"`
	SecretSet map[string]bool   `json:"secret_set"`
	Sources   []SourceView      `json:"sources"`
	BusyUntil time.Time         `json:"busy_until,omitzero"`
	// Certificates is how many servers the network knows by a certificate it took on first
	// use and still keeps (ForgetCertificates).
	Certificates int `json:"certificates,omitempty"`
	// Community marks a network that comes from a plugin file the user added; Hash is
	// that file's SHA-256.
	Community bool   `json:"community"`
	Hash      string `json:"hash,omitempty"`
}

// SourceView is one source row as a face shows it.
type SourceView struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	Off       bool              `json:"off"`
	BuiltIn   bool              `json:"built_in"`
	Complete  bool              `json:"complete"`
	Values    map[string]string `json:"values"`
	SecretSet map[string]bool   `json:"secret_set"`
}

// Networks returns every network, oldest first.
func (c *Core) Networks() []NetworkView {
	cfg := c.store.Config()
	now := c.now()
	views := []NetworkView{}
	for _, n := range c.all() {
		views = append(views, c.view(n, cfg, now))
	}
	return views
}

// Network returns one network.
func (c *Core) Network(id string) (NetworkView, error) {
	n, err := c.network(id)
	if err != nil {
		return NetworkView{}, err
	}
	return c.view(n, c.store.Config(), c.now()), nil
}

func (c *Core) view(n *network, cfg config.Config, now time.Time) NetworkView {
	m := n.plugin.Manifest
	net, secrets := cfg.Networks[m.ID], c.store.Secrets(m.ID)
	own, _ := values(m, net, secrets)
	v := NetworkView{Manifest: m, Off: net.Off, Values: map[string]string{}, SecretSet: map[string]bool{}, Sources: []SourceView{}}
	v.Ready, v.Missing = readiness(m, net, secrets)
	split(m.Settings, own, v.Values, v.SecretSet)
	for _, r := range rows(m, net, secrets) {
		sv := SourceView{ID: r.ID, Kind: r.Kind, Name: r.Name, Off: r.off, BuiltIn: r.builtIn, Complete: r.complete,
			Values: map[string]string{}, SecretSet: map[string]bool{}}
		split(r.kind.Fields, r.Values, sv.Values, sv.SecretSet)
		v.Sources = append(v.Sources, sv)
	}
	v.BusyUntil = c.busyUntil(m.ID)
	v.Certificates = c.certificates(m.ID)
	c.mu.Lock()
	if file := c.community[m.ID]; file != nil {
		v.Community, v.Hash = true, file.hash
	}
	c.mu.Unlock()
	return v
}

// split sorts values into those a face may see and the mere fact that a secret is stored.
func split(fields []sdk.Field, all map[string]string, visible map[string]string, secretSet map[string]bool) {
	for _, f := range fields {
		if f.Kind == sdk.Secret {
			secretSet[f.Key] = all[f.Key] != ""
		} else if v, ok := all[f.Key]; ok {
			visible[f.Key] = v
		}
	}
}

// SetOff switches a network off or on: the user's opt-out.
func (c *Core) SetOff(id string, off bool) error {
	n, err := c.network(id)
	if err != nil {
		return err
	}
	err = c.store.Update(func(cfg *config.Config) error {
		net := cfg.Networks[id]
		net.Off = off
		setNetwork(cfg, id, net)
		return nil
	})
	if err == nil && off {
		n.reset()
	}
	c.forget()
	return err
}

func setNetwork(cfg *config.Config, id string, net config.Network) {
	if cfg.Networks == nil {
		cfg.Networks = map[string]config.Network{}
	}
	cfg.Networks[id] = net
}

// check validates what the user typed for a set of fields. A key that is absent means
// "leave as it is"; for a secret, an empty value means "forget it".
func check(fields []sdk.Field, given map[string]string) error {
	known := map[string]sdk.Field{}
	for _, f := range fields {
		known[f.Key] = f
	}
	for key, value := range given {
		f, ok := known[key]
		if !ok {
			return fmt.Errorf("%w: there is no setting called %q here", ErrInvalid, key)
		}
		switch f.Kind {
		case sdk.Number:
			if _, err := strconv.Atoi(strings.TrimSpace(value)); value != "" && err != nil {
				return fmt.Errorf("%w: %s must be a whole number, not %q", ErrInvalid, f.Label, value)
			}
		case sdk.Toggle:
			if value != "true" && value != "false" {
				return fmt.Errorf("%w: %s must be on or off", ErrInvalid, f.Label)
			}
		}
		if len(value) > maxSettingLength || strings.ContainsAny(value, "\r\n\x00") {
			return fmt.Errorf("%w: %s must be one line of at most %d characters", ErrInvalid, f.Label, maxSettingLength)
		}
	}
	return nil
}

const maxSettingLength = 2000

// inASCII returns what the user typed with every host name in other letters than ASCII
// written as names are looked up ("café.example" as "xn--caf-dma.example"). Which
// fields hold a host is known from the manifest: those a "setting:" entry of its Reach
// names, for the kind of source given or, with "", for the network itself. Kept in one
// spelling, a name is the same to the plugin, to the reach rules and in a copy's locator.
func inASCII(m sdk.Manifest, kind string, fields []sdk.Field, given map[string]string) (map[string]string, error) {
	out := map[string]string{}
	for key, value := range given {
		out[key] = value
	}
	for _, entry := range m.Reach {
		rule, err := sdk.ParseReach(entry)
		value, typed := given[rule.Field]
		if err != nil || rule.Kind != sdk.ReachSetting || rule.SourceKind != kind || !typed {
			continue
		}
		if out[rule.Field], err = host.ASCII(value); err != nil {
			label := rule.Field
			for _, f := range fields {
				if f.Key == rule.Field {
					label = f.Label
				}
			}
			return nil, fmt.Errorf("%w: %s: %v", ErrInvalid, label, err)
		}
	}
	return out, nil
}

// apply writes the checked, non-secret values into a settings map.
func apply(fields []sdk.Field, given map[string]string, settings map[string]string) {
	for _, f := range fields {
		value, ok := given[f.Key]
		if !ok || f.Kind == sdk.Secret {
			continue
		}
		if value = strings.TrimSpace(value); value == "" {
			delete(settings, f.Key)
		} else {
			settings[f.Key] = value
		}
	}
}

// keep writes the secret values among what was given into the secrets file. It must not
// run inside a configuration update: both lock the same store.
func (c *Core) keep(network, sourceID string, fields []sdk.Field, given map[string]string) error {
	for _, f := range fields {
		if value, ok := given[f.Key]; ok && f.Kind == sdk.Secret {
			if err := c.store.SetSecret(network, config.SecretKey(sourceID, f.Key), strings.TrimSpace(value)); err != nil {
				return err
			}
		}
	}
	return nil
}

// SaveSettings stores values for a network's own fields.
func (c *Core) SaveSettings(id string, given map[string]string) error {
	n, err := c.network(id)
	if err != nil {
		return err
	}
	fields := n.plugin.Manifest.Settings
	if err := check(fields, given); err != nil {
		return err
	}
	if given, err = inASCII(n.plugin.Manifest, "", fields, given); err != nil {
		return err
	}
	err = c.store.Update(func(cfg *config.Config) error {
		net := cfg.Networks[id]
		if net.Settings == nil {
			net.Settings = map[string]string{}
		}
		apply(fields, given, net.Settings)
		setNetwork(cfg, id, net)
		return nil
	})
	if err == nil {
		err = c.keep(id, "", fields, given)
	}
	n.reset()
	c.forget()
	return err
}

// SourceInput is what the user entered for one source row. An empty ID adds a row. For a
// row that exists, a value that is not given stays as it is, and so does the name.
type SourceInput struct {
	ID     string            `json:"id"`
	Kind   string            `json:"kind"`
	Name   string            `json:"name"`
	Off    bool              `json:"off"`
	Values map[string]string `json:"values"`
}

// SaveSource adds a source row or changes one, and returns its id.
func (c *Core) SaveSource(id string, in SourceInput) (string, error) {
	n, err := c.network(id)
	if err != nil {
		return "", err
	}
	m := n.plugin.Manifest
	cfg := c.store.Config().Networks[id]
	kindID := in.Kind
	for _, r := range rows(m, cfg, nil) {
		if r.ID == in.ID && in.ID != "" {
			kindID = r.Kind
		}
	}
	kind, ok := m.Kind(kindID)
	if !ok {
		return "", fmt.Errorf("%w: %s has no kind of source called %q", ErrInvalid, m.Name, in.Kind)
	}
	if err := check(kind.Fields, in.Values); err != nil {
		return "", err
	}
	if in.Values, err = inASCII(m, kind.Kind, kind.Fields, in.Values); err != nil {
		return "", err
	}
	if len(in.Name) > maxSettingLength || strings.ContainsAny(in.Name, "\r\n\x00") {
		return "", fmt.Errorf("%w: the name must be one short line", ErrInvalid)
	}
	rowID := in.ID
	if rowID == "" && !hasRequired(kind) {
		return "", fmt.Errorf("%w: %s exists only once; it can be switched on or off", ErrInvalid, kind.Name)
	}
	if rowID == "" {
		raw := make([]byte, 4)
		if _, err := rand.Read(raw); err != nil {
			return "", err
		}
		rowID = "r" + hex.EncodeToString(raw)
	}
	err = c.store.Update(func(cfg *config.Config) error {
		net := cfg.Networks[id]
		at := -1
		for i, s := range net.Sources {
			if s.ID == rowID {
				at = i
			}
		}
		if at < 0 {
			if in.ID != "" && !isBuiltIn(kind, in.ID) {
				return fmt.Errorf("%w: that source no longer exists", ErrInvalid)
			}
			net.Sources = append(net.Sources, config.Source{ID: rowID, Kind: kind.Kind})
			at = len(net.Sources) - 1
		}
		s := &net.Sources[at]
		// Like a value, a name that is not given stays: the switch of a row saves the
		// row without one, and must not cost the row what the user called it.
		if name := strings.TrimSpace(in.Name); name != "" {
			s.Name = name
		}
		s.Off = in.Off
		if s.Settings == nil {
			s.Settings = map[string]string{}
		}
		apply(kind.Fields, in.Values, s.Settings)
		setNetwork(cfg, id, net)
		return nil
	})
	if err == nil {
		err = c.keep(id, rowID, kind.Fields, in.Values)
	}
	n.reset()
	c.forget()
	return rowID, err
}

// hasRequired reports whether rows of a kind are told apart by something the user must
// enter. A kind without that is one service, of which there cannot be a second.
func hasRequired(kind sdk.SourceKind) bool {
	for _, f := range kind.Fields {
		if f.Required {
			return true
		}
	}
	return false
}

func isBuiltIn(kind sdk.SourceKind, id string) bool {
	for _, d := range kind.Defaults {
		if d.ID == id {
			return true
		}
	}
	return false
}

// RemoveSource deletes a row the user added, together with its secrets. A row the plugin
// ships cannot be removed, only switched off.
func (c *Core) RemoveSource(id, rowID string) error {
	n, err := c.network(id)
	if err != nil {
		return err
	}
	var kind sdk.SourceKind
	err = c.store.Update(func(cfg *config.Config) error {
		net := cfg.Networks[id]
		for i, s := range net.Sources {
			if s.ID != rowID {
				continue
			}
			k, _ := n.plugin.Manifest.Kind(s.Kind)
			if isBuiltIn(k, rowID) {
				break
			}
			kind = k
			net.Sources = append(net.Sources[:i], net.Sources[i+1:]...)
			setNetwork(cfg, id, net)
			return nil
		}
		return fmt.Errorf("%w: only a source you added yourself can be removed; others can be switched off", ErrInvalid)
	})
	if err != nil {
		return err
	}
	for _, f := range kind.Fields {
		if f.Kind == sdk.Secret {
			if err := c.store.SetSecret(id, config.SecretKey(rowID, f.Key), ""); err != nil {
				return err
			}
		}
	}
	n.reset()
	c.forget()
	return nil
}
