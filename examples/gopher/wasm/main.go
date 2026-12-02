//go:build wasip1

// Command wasm is the Gopher plugin as one WebAssembly file; `make plugins` builds it.
package main

import (
	"github.com/SaibotiX/strata/examples/gopher"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(gopher.Plugin) }
