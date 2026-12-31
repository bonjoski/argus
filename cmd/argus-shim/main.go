package main

import (
	"context"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"bonjoski/argus/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	progName := filepath.Base(os.Args[0])
	var args []string
	if progName == "argus-shim" {
		if len(os.Args) < 2 {
			os.Exit(1)
		}
		// argus-shim <tool> <args...>
		args = append([]string{"shim", "exec"}, os.Args[1:]...)
	} else {
		// Invoked directly via symlink (e.g. ~/.argus/bin/npm)
		args = append([]string{"shim", "exec", progName}, os.Args[1:]...)
	}

	os.Exit(cli.RunCLI(ctx, args, os.Stdin, os.Stdout, os.Stderr))
}
