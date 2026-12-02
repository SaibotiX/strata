//go:build wasip1

// Command bittorrent is the BitTorrent network as a WebAssembly plugin file.
package main

import (
	"github.com/SaibotiX/strata/plugins/bittorrent"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(bittorrent.Plugin) }
