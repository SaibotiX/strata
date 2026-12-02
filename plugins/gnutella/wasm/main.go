//go:build wasip1

// Command gnutella is the Gnutella network as a WebAssembly plugin file.
package main

import (
	"github.com/SaibotiX/strata/plugins/gnutella"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(gnutella.Plugin) }
