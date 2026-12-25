package cli

import (
	"fmt"
	"os/signal"
	"syscall"

	"github.com/agyard/agsecret/internal/selfupdate"
	"github.com/spf13/cobra"
)

func newUpdate(o *options) *cobra.Command {
	var checkOnly, force bool
	var targetVersion string
	c := addJSONFlag(&cobra.Command{
		Use:        "update",
		Aliases:    []string{"upgrade"},
		SuggestFor: []string{"self-update"},
		Short:      "Update agsecret in place from GitHub Releases",
		Long: `Check GitHub Releases for a newer agsecret release, verify its SHA-256
checksum against checksums.txt, and atomically replace the running binary.
If agsecret serve is running as a service, restart it after updating.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			runner := o.selfUpdate
			if runner == nil {
				runner = selfupdate.Run
			}
			res, err := runner(ctx, selfupdate.Options{
				CurrentVersion: Version,
				TargetVersion:  targetVersion,
				CheckOnly:      checkOnly,
				Force:          force,
			})
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if o.json {
				return encodeJSON(out, res)
			}
			switch {
			case res.Updated:
				_, err = fmt.Fprintf(out, "Updated agsecret: %s -> %s (%s)\n", res.CurrentVersion, res.TargetVersion, res.Executable)
			case checkOnly && res.UpdateAvailable:
				_, err = fmt.Fprintf(out, "Update available: %s -> %s\n", res.CurrentVersion, res.TargetVersion)
			case checkOnly:
				_, err = fmt.Fprintf(out, "agsecret is up to date (%s)\n", res.CurrentVersion)
			default:
				_, err = fmt.Fprintf(out, "agsecret is already up to date (%s)\n", res.CurrentVersion)
			}
			return err
		},
	}, o)
	f := c.Flags()
	f.BoolVar(&checkOnly, "check", false, "check whether a newer release is available without installing")
	f.StringVar(&targetVersion, "version", "", "install a specific release version (e.g. v0.3.0)")
	f.BoolVar(&force, "force", false, "reinstall even if the current version already matches")
	return c
}
