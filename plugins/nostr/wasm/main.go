//go:build wasip1

// Command nostr is the Nostr network as a WebAssembly plugin file.
package main

import (
	"github.com/SaibotiX/strata/plugins/nostr"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(nostr.Plugin) }
