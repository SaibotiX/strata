//go:build wasip1

// Command ed2k is the eD2k network as a WebAssembly plugin file.
package main

import (
	"github.com/SaibotiX/strata/plugins/ed2k"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(ed2k.Plugin) }
