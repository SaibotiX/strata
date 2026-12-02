//go:build wasip1

// Command bluesky is the Bluesky network as a WebAssembly plugin file.
package main

import (
	"github.com/SaibotiX/strata/plugins/bluesky"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(bluesky.Plugin) }
