//go:build wasip1

// Command wasm is the Gemini plugin as one WebAssembly file; `make plugins` builds it.
package main

import (
	"github.com/SaibotiX/strata/plugins/gemini"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(gemini.Plugin) }
