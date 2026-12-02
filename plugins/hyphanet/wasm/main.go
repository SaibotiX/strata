//go:build wasip1

// Command wasm is the Hyphanet plugin as one WebAssembly file. Built so it checks links
// only: a plugin file's namers are never run.
package main

import (
	"github.com/SaibotiX/strata/plugins/hyphanet"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(hyphanet.Plugin) }
