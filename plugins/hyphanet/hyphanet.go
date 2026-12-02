// Package hyphanet is the strata network for Hyphanet, the anonymous store that was called
// Freenet until 2023.
//
// Nobody on Hyphanet can be asked who holds a file: holders are hidden by design. What can
// be asked is the user's own node, a program on this computer, and the only question it
// answers is "fetch this key". So a question here is a retrieval by the node, of which
// strata is told the outcome and not one byte (ask.go). A key comes from a link the user
// gave the file (key.go), or is the file's own, which the node works out when it is handed
// the file: that is the namers of this plugin, behind a switch the user gives (namer.go).
// The node is spoken to in its client protocol, FCP (fcp.go). This file holds the manifest.
package hyphanet

import (
	"context"

	"github.com/SaibotiX/strata/sdk"
)

// Plugin is the Hyphanet network.
var Plugin = sdk.Plugin{Manifest: manifest, Open: open, Namers: namers}

// grantKey is the setting with which the user lets files be handed to the node.
const grantKey = "handover"

var manifest = sdk.Manifest{
	Contract: sdk.Contract,
	ID:       "hyphanet",
	Version:  "0.1.0",
	Name:     "Hyphanet",
	Born:     2000,
	Summary: "An anonymous store, called Freenet until 2023: files lie in encrypted blocks on the " +
		"computers of everybody who takes part, under keys, and nobody can say who holds one. " +
		"It is asked through your own node, a program on this computer.",
	Exposure: "Only your own Hyphanet node is asked, a program on this computer: to answer, it fetches the file " +
		"from Hyphanet as it fetches anything, and strata is handed none of the bytes. The blocks pass through " +
		"the node and stay in its short-term cache for about half an hour, so a find soon after another one, " +
		"or after you inserted the file at this node, may come from the node itself.",
	// No search: the network has no search of files. By bytes it is asked by the keys the
	// node works out for a file.
	Locate: []string{schemeCHK},
	Leads:  prefixes,
	// A key as the node's own pages show it, which is what people copy.
	BareLeads: []string{"CHK@", "SSK@", "USK@", "KSK@"},
	Settings: []sdk.Field{{
		Key:   grantKey,
		Label: "Hand files to the node to work out their keys",
		Kind:  sdk.Toggle,
		Help: "strata then hands each file you follow by its path to your own Hyphanet node, which works out " +
			"the key the file would have there and inserts nothing. A file is handed over once for each of " +
			"two keys: that of its bytes alone, and that of its bytes under its file name, the second only " +
			"while \"Also ask by file name\" is on for the file. Asking by a key makes your node fetch the " +
			"file from Hyphanet if it is there.",
	}},
	// The node on this computer, at the port a node listens on for programs, and nobody
	// else: the node is the one that talks to the network.
	Reach: []string{"local:9481"},
	// The only probe is a retrieval: never while the user is away.
	Pace: sdk.Pace{Unattended: false},
	// A fetch takes as long as the network needs for the file's blocks. The time is cut
	// in three so that the plugin ends each part with words of its own before the core
	// ends the call: each of the file's two keys is asked for (namerPatience), then the
	// question is put (fetchPatience), and over a minute is to spare.
	Patience: int(sdk.MaxPatience.Seconds()),
}

// network is Hyphanet, switched on. It holds nothing: every call opens its own connection
// to the node and ends it.
type network struct {
	sdk.Unsupported // no search and no hand-off: a key is what every program of the network opens
	host            sdk.Host
}

func open(h sdk.Host) (sdk.Network, error) {
	return &network{host: h}, nil
}

// Check says hello to the node, shows what it calls itself, and asks how many other nodes
// it is connected to: a node without one finds nothing, and its "not found" would read
// like any other.
func (n *network) Check(ctx context.Context, out sdk.Sink) error {
	s, err := connect(ctx, n.host, out.Trace)
	if err != nil {
		return err
	}
	defer s.close()
	return s.standing(ctx)
}
