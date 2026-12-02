//go:build wasip1

// Command wasm is the Internet Archive network as one WebAssembly plugin file.
package main

import (
	"github.com/SaibotiX/strata/plugins/internetarchive"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(internetarchive.Plugin) }
