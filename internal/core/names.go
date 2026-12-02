package core

import (
	"context"
	"os"

	"github.com/SaibotiX/strata/internal/ledger"
	"github.com/SaibotiX/strata/internal/passport"
	"github.com/SaibotiX/strata/sdk"
)

// A file gets the name of every namer when its bytes are read: when it is added. A namer
// that came later, with a new strata, finds files in the library that it never read. This
// file gives them their names: the namers the linked networks bring, which names a file
// lacks, and reading it again where it lies.
//
// A namer may name a file by its file name too. That name is the file's while the file is
// called so: a file's name changes only when the file is added again, which reads its bytes
// and names it anew (ledger.AddFile). So a file that has a name of such a namer has the one
// for what it is called now.

// fromBytes returns, by scheme and profile, the namers of the linked networks whose names
// depend on the bytes alone. Every other name under a profile is taken to be made from the
// file's name too and stays on this computer while the user keeps that name private: the
// name of a namer that says so, and one whose namer is no longer here to say.
func (c *Core) fromBytes() map[[2]string]bool {
	known := map[[2]string]bool{}
	for _, n := range c.all() {
		for _, namer := range n.plugin.Namers {
			if !namer.UsesLabel {
				known[[2]string{namer.Scheme, namer.Profile}] = true
			}
		}
	}
	return known
}

// lacking returns the namers of the linked networks whose name a file does not have and
// would get by being read again: those that compute it themselves.
func (c *Core) lacking(f ledger.File) []sdk.Namer {
	has := map[[2]string]bool{}
	for _, n := range f.Names {
		has[[2]string{n.Scheme, n.Profile}] = true
	}
	var lacking []sdk.Namer
	for _, n := range c.all() {
		for _, namer := range n.plugin.Namers {
			if namer.New != nil && !has[[2]string{namer.Scheme, namer.Profile}] {
				lacking = append(lacking, namer)
			}
		}
	}
	return lacking
}

// Complete gives the files of the library the names they lack, and returns how many files
// got some. A file is read again at the path it was added from, one file at a time, and its
// names are kept only if the bytes there still have its SHA-256. A file that came through
// the browser has no path, and one that moved or changed is no longer that file: those keep
// the names they have until the user adds the file again. Nothing is told to any network.
func (c *Core) Complete(ctx context.Context) (int, error) {
	files, err := c.ledger.Files()
	if err != nil {
		return 0, err
	}
	named := 0
	for _, f := range files {
		lacking := c.lacking(f)
		if len(lacking) == 0 || f.Path == "" {
			continue
		}
		names := c.reread(ctx, f, lacking)
		if err := ctx.Err(); err != nil {
			return named, err
		}
		if len(names) == 0 {
			continue
		}
		// A file removed while it was read has no ledger to keep its names.
		if err := c.ledger.AddNames(f.ID, names); err != nil && err != ledger.ErrNoFile {
			return named, err
		}
		named++
	}
	if named > 0 {
		c.forget() // a survey kept for replay was asked without the new names
	}
	return named, nil
}

// reread computes the names of the given namers from the file at f.Path, and returns none
// when what lies there cannot be read or is not the file any more.
func (c *Core) reread(ctx context.Context, f ledger.File, namers []sdk.Namer) []sdk.Name {
	file, err := os.Open(f.Path)
	if err != nil {
		return nil
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() != f.Size {
		return nil
	}
	run := []passport.Namer{passport.SHA256}
	for _, namer := range namers {
		run = append(run, passport.Brought(namer, f.Label))
	}
	p, err := c.compute(ctx, file, f.Size, run)
	if err != nil || p.Name(passport.SHA256.Scheme()) != f.ID {
		return nil
	}
	return p.Names[1:]
}
