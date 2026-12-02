//go:build wasip1

// Command ftp is the FTP network as a WebAssembly plugin file.
package main

import (
	"github.com/SaibotiX/strata/plugins/ftp"
	"github.com/SaibotiX/strata/sdk"
)

func main() { sdk.Main(ftp.Plugin) }
