// Package plugins lists the networks that are linked into the strata binary. Adding a
// network adds one line here and a folder beside this file; nothing else changes.
package plugins

import (
	"github.com/SaibotiX/strata/plugins/bittorrent"
	"github.com/SaibotiX/strata/plugins/blossom"
	"github.com/SaibotiX/strata/plugins/bluesky"
	"github.com/SaibotiX/strata/plugins/directconnect"
	"github.com/SaibotiX/strata/plugins/ed2k"
	"github.com/SaibotiX/strata/plugins/ftp"
	"github.com/SaibotiX/strata/plugins/gemini"
	"github.com/SaibotiX/strata/plugins/gnutella"
	"github.com/SaibotiX/strata/plugins/hyphanet"
	"github.com/SaibotiX/strata/plugins/internetarchive"
	"github.com/SaibotiX/strata/plugins/ipfs"
	"github.com/SaibotiX/strata/plugins/irc"
	"github.com/SaibotiX/strata/plugins/kad"
	"github.com/SaibotiX/strata/plugins/nostr"
	"github.com/SaibotiX/strata/plugins/usenet"
	"github.com/SaibotiX/strata/plugins/web"
	"github.com/SaibotiX/strata/sdk"
)

// Builtin returns the linked networks.
func Builtin() []sdk.Plugin {
	return []sdk.Plugin{
		bittorrent.Plugin,
		blossom.Plugin,
		bluesky.Plugin,
		directconnect.Plugin,
		ed2k.Plugin,
		ftp.Plugin,
		gemini.Plugin,
		gnutella.Plugin,
		hyphanet.Plugin,
		internetarchive.Plugin,
		ipfs.Plugin,
		irc.Plugin,
		kad.Plugin,
		nostr.Plugin,
		usenet.Plugin,
		web.Plugin,
	}
}
