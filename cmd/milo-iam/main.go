// Command milo-iam is the IAM plugin for datumctl. It presents the iam.miloapis.com/v1alpha1 workload identity
// API as resource-oriented commands, reusing the user's datumctl identity and project when datumctl runs it, and a
// kubeconfig for direct use against a control plane.
package main

import (
	"context"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"go.datum.net/datumctl/plugin"
)

func main() {
	// Serve --plugin-manifest before cobra runs, so the manifest answers even where flag parsing would fail.
	plugin.ServeManifest(pluginManifest())

	streams := stdStreams()
	root := newRootCommand(streams)
	// Flag parse errors are usage errors (exit 2), not generic failures.
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return usageErrorf("%v", err)
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := root.ExecuteContext(ctx)
	stop()
	os.Exit(renderExit(streams, err))
}

// renderExit prints an error without a Go stack trace, with its fix when it has one, and returns the exit code.
func renderExit(streams IOStreams, err error) int {
	if err == nil {
		return exitOK
	}
	ce := toCLIError(err)
	msg := ce.msg
	if !ce.lined {
		msg = printable(msg)
	}
	_, _ = streams.ErrOut.Write([]byte("Error: " + msg + "\n"))
	if ce.fix != "" {
		_, _ = streams.ErrOut.Write([]byte("Fix:   " + printable(ce.fix) + "\n"))
	}
	return ce.code
}

// toCLIError normalizes any error into a *cliError: cobra's own errors (an unknown command or flag, a wrong number of
// arguments) are usage errors; everything else is classified by its HTTP status or transport.
func toCLIError(err error) *cliError {
	if ce, ok := err.(*cliError); ok {
		return ce
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "unknown command") {
		// cobra quotes the typed name with %q and suggests only this plugin's command names, one to a line.
		ce := newCLIError(exitUsage, msg)
		ce.lined = true
		return ce
	}
	if strings.HasPrefix(msg, "unknown flag") ||
		strings.HasPrefix(msg, "unknown shorthand flag") ||
		strings.HasPrefix(msg, "accepts ") ||
		strings.HasPrefix(msg, "requires ") ||
		strings.HasPrefix(msg, "required flag") ||
		strings.HasPrefix(msg, "if any flags in the group") {
		return newCLIError(exitUsage, msg)
	}
	return classifyError(err)
}
