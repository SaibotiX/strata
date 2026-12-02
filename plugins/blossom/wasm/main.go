//go:build wasip1

// Command blossom is the Blossom network as a WebAssembly plugin file.
package main

import (
	"github.com/SaibotiX/strata/plugins/blossom"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(blossom.Plugin) }
