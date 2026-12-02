package directconnect

// Who strata is at ADC hubs.
//
// An ADC client has a private id, the PID, which only its hubs see, and a client id, the
// CID, which the hub passes to everybody: the CID is the Tiger hash of the PID, and a hub
// checks that ("Hubs must check that the hash(PID) == CID", ADC specification, 5.3.4). "Clients
// should keep the same PID between sessions and hubs" (3.5.2): hubs register and ban
// clients by CID, so a client that came with a new one each time would look like somebody
// who evades that.
//
// So the PID is made once, of 24 random bytes from the host, in the call that first needs
// it, and kept for good under one key, through the host's store: the one thing this plugin
// keeps without a time to end, because it must never be made anew. Every ADC hub the user
// adds sees the same CID; the manifest says so. NMDC knows no such id.
//
// Nothing of it reaches a locator, a memo, a source or a trace.

import (
	"encoding/base32"
	"fmt"
	"time"

	"github.com/SaibotiX/strata/sdk/tiger"
)

// pidKey is the key the private id lies under. It never changes.
const pidKey = "identity/pid"

// b32 is base32 as both protocols write it: upper case, no padding.
var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// identity is who strata is at ADC hubs, in the base32 both ids travel in.
type identity struct{ pid, cid string }

// identify returns the identity, making it at its first use. It fails where the store
// cannot be read or takes nothing: a second identity is never made, and one that could
// not be kept would be a second one at the next call.
func (n *network) identify() (identity, error) {
	// Calls of one run take turns: two that both found nothing would make two.
	n.naming.Lock()
	defer n.naming.Unlock()
	pid, err := n.host.Load(pidKey)
	if err != nil {
		return identity{}, fmt.Errorf("strata could not read the id it is known by at ADC hubs (%v), and makes no second one: no ADC hub was asked", err)
	}
	if len(pid) != tiger.Size {
		// Nothing kept, or something that is no id of this plugin's making.
		pid = make([]byte, tiger.Size)
		n.host.Random(pid)
		if err := n.host.Store(pidKey, pid, time.Time{}); err != nil {
			return identity{}, fmt.Errorf("strata could not keep the id it would be known by at ADC hubs (%v), and uses none it cannot keep: no ADC hub was asked", err)
		}
	}
	hash := tiger.New()
	hash.Write(pid)
	return identity{pid: b32.EncodeToString(pid), cid: b32.EncodeToString(hash.Sum(nil))}, nil
}
