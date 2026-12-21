package main

import (
	"errors"
	"os"

	"github.com/web-casa/mygo-pgp/internal/cli"
	"github.com/web-casa/mygo-pgp/internal/hwunlock"
)

func main() {
	if err := cli.Execute(os.Args[1:], os.Stdout, os.Stderr, hwunlock.DefaultRegistry()); err != nil {
		var silent *cli.SilentExitError
		if errors.As(err, &silent) && silent.ExitCode != 0 {
			os.Exit(silent.ExitCode)
		}
		os.Exit(1)
	}
}
