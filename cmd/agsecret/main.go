package main

import (
	"os"

	"github.com/agyard/agsecret/internal/cli"
	"github.com/agyard/agsecret/internal/selfupdate"
)

func main() {
	selfupdate.CleanupOld()
	os.Exit(cli.Execute(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
