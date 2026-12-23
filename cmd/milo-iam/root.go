package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

// newRootCommand builds the command tree. datumctl runs the binary as `milo-iam <args>` for `datumctl iam <args>`.
func newRootCommand(streams IOStreams) *cobra.Command {
	return buildRoot(newApp(streams, &globalOptions{output: outputTable}))
}

// buildRoot builds the command tree around a, whose options the global flags set.
func buildRoot(a *app) *cobra.Command {
	opts := a.opts
	root := &cobra.Command{
		Use:   "iam",
		Short: "Manage workload identity in a Datum project",
		Long: `Manage workload identity in a Datum project.

A workload identity issuer is a token issuer your workloads already have, such as
a Kubernetes cluster, a CI platform or your identity provider, registered in a
project so that Datum can verify the tokens it signs. What those tokens may do is
granted separately, by the services that accept them.

  issuer   register an issuer, read its status, rotate pasted keys, disable it

Commands act on the active project. Choose another with --project, either before
the plugin name (datumctl --project P iam ...) or after it.

Output is a table by default; -o json|yaml prints the API objects, for scripts.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
		PersistentPreRunE: func(_ *cobra.Command, _ []string) error {
			if !isValidOutput(opts.output) {
				return usageErrorf("invalid -o %q: must be one of %v", opts.output, validOutputs())
			}
			return nil
		},
	}
	// --plugin-manifest is served by plugin.ServeManifest in main, before cobra runs, so it isn't a flag here.
	pf := root.PersistentFlags()
	pf.StringVar(&opts.kubeconfig, "kubeconfig", "",
		"Path to a kubeconfig, to reach a control plane directly instead of through datumctl")
	pf.StringVar(&opts.project, "project", "",
		"Project to act on (defaults to datumctl's active project)")
	pf.StringVarP(&opts.output, "output", "o", outputTable, "Output format: table|json|yaml|name")

	root.AddCommand(newIssuerCommand(a))
	root.AddCommand(newVersionCommand(a.io))
	initHelpFlags(root)
	return root
}

// initHelpFlags gives every command its --help flag now. cobra otherwise adds it only after finding the command, and
// while finding it doesn't know that --help takes no value, so in "iam --help --kubeconfig FILE" it took --kubeconfig
// as the value of --help and FILE as a command.
func initHelpFlags(c *cobra.Command) {
	c.InitDefaultHelpFlag()
	for _, sub := range c.Commands() {
		initHelpFlags(sub)
	}
}

func newVersionCommand(streams IOStreams) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the plugin's version",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(streams.Out, "milo-iam %s (API %s)\n", pluginVersion, iamGroupVersion)
			return err
		},
	}
}
