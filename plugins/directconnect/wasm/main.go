//go:build wasip1

// Command directconnect is the Direct Connect network as a WebAssembly plugin file.
package main

import (
	"github.com/SaibotiX/strata/plugins/directconnect"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(directconnect.Plugin) }
