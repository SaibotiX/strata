//go:build wasip1

// Command web is the web network as a WebAssembly plugin file.
package main

import (
	"github.com/SaibotiX/strata/plugins/web"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(web.Plugin) }
