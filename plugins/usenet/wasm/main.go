//go:build wasip1

// Command usenet is the Usenet network as a WebAssembly plugin file.
package main

import (
	"github.com/SaibotiX/strata/plugins/usenet"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(usenet.Plugin) }
