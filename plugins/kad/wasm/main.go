//go:build wasip1

// Command kad is the Kad network as a WebAssembly plugin file.
package main

import (
	"github.com/SaibotiX/strata/plugins/kad"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(kad.Plugin) }
