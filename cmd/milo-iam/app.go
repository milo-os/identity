package main

import (
	"fmt"
	"time"

	"go.datum.net/datumctl/plugin"
	"k8s.io/client-go/dynamic"
)

// globalOptions holds the flags every command shares.
type globalOptions struct {
	kubeconfig string
	project    string
	output     string
}

// app is what commands share. It builds the client lazily, so help, completion and --plugin-manifest never touch
// credentials or the network.
type app struct {
	io   IOStreams
	opts *globalOptions

	// clientFactory builds the client and its target; tests inject a fake.
	clientFactory func() (dynamic.Interface, *target, error)
	// now is the clock for ages; tests fix it.
	now func() time.Time
	// interactive reports whether a confirmation can be asked; tests override it.
	interactive func() bool

	resolved     bool
	cachedClient dynamic.Interface
	cachedTarget *target
	cachedErr    error
}

func newApp(streams IOStreams, opts *globalOptions) *app {
	a := &app{io: streams, opts: opts, now: time.Now}
	a.clientFactory = a.defaultClientFactory
	a.interactive = a.stdinIsTerminal
	return a
}

func (a *app) defaultClientFactory() (dynamic.Interface, *target, error) {
	t, err := resolveTarget(a.opts.kubeconfig, a.opts.project, plugin.Context(), plugin.Token)
	if err != nil {
		return nil, nil, err
	}
	c, err := dynamic.NewForConfig(t.config)
	if err != nil {
		return nil, nil, newCLIError(exitUnavailable, fmt.Sprintf("cannot build an API client: %v", err)).withCause(err)
	}
	return c, t, nil
}

// client resolves the client once per command.
func (a *app) client() (dynamic.Interface, *target, error) {
	if !a.resolved {
		a.cachedClient, a.cachedTarget, a.cachedErr = a.clientFactory()
		a.resolved = true
	}
	return a.cachedClient, a.cachedTarget, a.cachedErr
}

// again is t.again: what a suggested command adds to act on the same project through the same connection.
func (a *app) again(t *target) string { return t.again() }

// issuers is the issuer API on the target, and the target for messages.
func (a *app) issuers() (dynamic.ResourceInterface, *target, error) {
	c, t, err := a.client()
	if err != nil {
		return nil, nil, err
	}
	return c.Resource(issuerGVR), t, nil
}
