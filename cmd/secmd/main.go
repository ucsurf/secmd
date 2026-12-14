// Command secmd checks a repository's SECURITY.md for the basics.
package main

import (
	"os"

	"github.com/ucsurf/secmd/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr, os.Getenv))
}
