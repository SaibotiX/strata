package passport

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/SaibotiX/strata/sdk"
)

// Brought returns a namer a plugin brings as one Compute can run beside the pure schemes,
// over a file called label. The file's name reaches only a namer that declares it names by
// it (sdk.Namer.UsesLabel): no other can put it into a name. Plugin code is run guarded: a
// namer that panics, refuses bytes or gives no usable name costs the passport that one name
// and is reported in Passport.Faults.
func Brought(n sdk.Namer, label string) Namer {
	if !n.UsesLabel {
		label = ""
	}
	return brought{n, label}
}

type brought struct {
	namer sdk.Namer
	label string // the file's name, for a namer that uses it
}

func (b brought) Scheme() string  { return b.namer.Scheme }
func (b brought) Profile() string { return b.namer.Profile }
func (b brought) Label() string   { return b.namer.Label }

func (b brought) New(size int64) Hasher {
	r := &run{}
	r.guard(func() {
		if r.naming = b.namer.New(sdk.Subject{Size: size, Label: b.label}); r.naming == nil {
			r.fault = errors.New("its New function returned nothing")
		}
	})
	return r
}

// run is one run of a plugin's namer. After its first fault it does nothing more.
type run struct {
	naming sdk.Naming
	fault  error
}

// guard runs one step of plugin code and turns a panic into the run's fault.
func (r *run) guard(step func()) {
	defer func() {
		if broke := recover(); broke != nil {
			r.fault = fmt.Errorf("its code broke (%v): a fault in the plugin, not in the file", broke)
		}
	}()
	step()
}

func (r *run) Write(p []byte) (int, error) {
	if r.fault == nil {
		r.guard(func() {
			if n, err := r.naming.Write(p); err != nil || n != len(p) {
				r.fault = fmt.Errorf("it took %d of %d bytes it was given (%v)", n, len(p), err)
			}
		})
	}
	return len(p), nil
}

func (r *run) Name() string {
	var raw []byte
	if r.fault == nil {
		r.guard(func() { raw = r.naming.Sum() })
	}
	switch {
	case r.fault != nil:
		return ""
	case len(raw) == 0:
		r.fault = errors.New("it gave no name")
		return ""
	case len(raw) > sdk.NameLimit:
		r.fault = fmt.Errorf("it gave a name of %d bytes, and a name has at most %d", len(raw), sdk.NameLimit)
		return ""
	}
	return hex.EncodeToString(raw)
}
