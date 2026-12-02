//go:build wasip1

// Command ipfs is the IPFS network as a WebAssembly plugin file.
package main

import (
	"github.com/SaibotiX/strata/plugins/ipfs"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(ipfs.Plugin) }
