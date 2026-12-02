package core

import (
	"context"
	"fmt"
	"os"
	"slices"

	"github.com/SaibotiX/strata/internal/ledger"
	"github.com/SaibotiX/strata/internal/passport"
	"github.com/SaibotiX/strata/sdk"
)

// Some names only a program of the user's own can compute, as a Hyphanet node computes a
// file's key. A network brings a namer for such a name that hands the file to that program
// (sdk.Namer.Ask). This file decides when that happens and does it: never when a file is
// added or strata starts, only when the network is asked about the file; only while the
// user has the namer's switch on; and only for a file that still lies, unchanged, where it
// was added from, because strata keeps no file. The name is then the file's for good.

// asking says what stands between a file and the names one network would ask a program for.
type asking struct {
	// now lists the namers to run before the network is asked: the file lacks their
	// name, the user allows them, and the file can be read again.
	now []sdk.Namer
	// off is what people call the switch that is off, for a name the file lacks.
	off string
	// unread says a name is lacking and allowed, but the file came through the browser.
	unread bool
	// private says a name is lacking that would be made from the file's name, which the
	// user keeps on this computer.
	private bool
}

func (c *Core) asking(n *network, file ledger.File) asking {
	var a asking
	m := n.plugin.Manifest
	settings, _ := values(m, c.store.Config().Networks[m.ID], nil)
	for _, namer := range n.plugin.Namers {
		has := slices.ContainsFunc(file.Names, func(name sdk.Name) bool {
			return name.Scheme == namer.Scheme && name.Profile == namer.Profile
		})
		switch {
		case namer.Ask == nil || has || !slices.Contains(m.Locate, namer.Scheme):
		case settings[namer.Grant] != "true":
			for _, field := range m.Settings {
				if field.Key == namer.Grant {
					a.off = field.Label
				}
			}
		case namer.UsesLabel && !file.ByName:
			a.private = true
		case file.Path == "":
			a.unread = true
		default:
			a.now = append(a.now, namer)
		}
	}
	return a
}

// named is a network that is asked about a file once the names the file lacks were asked
// for. Everything else it does as the network itself.
type named struct {
	sdk.Network
	core   *Core
	host   sdk.Host
	file   ledger.File
	namers []sdk.Namer
}

// Locate asks for each name, inside the time the question may take, and then asks the
// network with the names that came. A name that did not come costs the question that name:
// only where nothing else is left to ask by is its failure the network's answer.
func (w *named) Locate(ctx context.Context, f sdk.File, out sdk.Sink) error {
	var failed error
	for _, namer := range w.namers {
		name, err := w.core.ask(ctx, w.host, w.file, namer, out.Trace)
		if err != nil {
			if failed == nil {
				failed = err
			}
			continue
		}
		f.Names = append(f.Names, name)
		if namer.UsesLabel {
			f.Label = w.file.Label // a name made from the file's name comes with it (forLocate)
		}
	}
	if failed != nil {
		if len(f.Names) == 0 && f.Label == "" && len(f.Known) == 0 {
			return failed
		}
		out.Trace("Asked without that name: " + failed.Error())
	}
	return w.Network.Locate(ctx, f, out)
}

// ask hands a library file to one namer, as it lies where it was added from, and keeps the
// name with the file if what was handed over was still that file.
func (c *Core) ask(ctx context.Context, h sdk.Host, file ledger.File, namer sdk.Namer, trace func(string)) (sdk.Name, error) {
	moved := func() error {
		return fmt.Errorf("the name %q was not computed: %s no longer lies at %s as it was added, and strata keeps no file. Add it again from where it lies now",
			namer.Label, file.Label, file.Path)
	}
	from, err := os.Open(file.Path)
	if err != nil {
		return sdk.Name{}, moved()
	}
	defer from.Close()
	if info, err := from.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() != file.Size {
		return sdk.Name{}, moved()
	}
	name, sum, err := passport.Ask(ctx, namer, h, sdk.Subject{Size: file.Size, Label: file.Label}, from, trace)
	if err != nil {
		return sdk.Name{}, err
	}
	if sum != file.ID {
		return sdk.Name{}, moved()
	}
	if err := c.ledger.AddNames(file.ID, []sdk.Name{name}); err != nil {
		return sdk.Name{}, fmt.Errorf("the name %q could not be kept: %w", namer.Label, err)
	}
	return name, nil
}

// asked returns the names a file keeps when it is added again under label: those a program
// of the user's computed, which reading the bytes anew does not bring back. One made from
// the file's name too is kept only while the file is still called so. Without this, every
// time a file was added again it would be handed to that program once more.
func (c *Core) asked(old ledger.File, label string) []sdk.Name {
	var names []sdk.Name
	for _, n := range c.all() {
		for _, namer := range n.plugin.Namers {
			if namer.Ask == nil || namer.UsesLabel && old.Label != label {
				continue
			}
			for _, name := range old.Names {
				if name.Scheme == namer.Scheme && name.Profile == namer.Profile {
					names = append(names, name)
				}
			}
		}
	}
	return names
}
