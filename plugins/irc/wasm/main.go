//go:build wasip1

// Command irc is the IRC network as a WebAssembly plugin file.
package main

import (
	"github.com/SaibotiX/strata/plugins/irc"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(irc.Plugin) }
