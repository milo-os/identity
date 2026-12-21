package main

import (
	"go.datum.net/datumctl/plugin"
)

const (
	pluginName        = "iam"
	pluginDescription = "Manage workload identity issuers in a Datum project"
	// pluginAPIVersion is the version of the datumctl to plugin contract this binary speaks, not an API version.
	pluginAPIVersion = 1
	// minAPIVersion is the lowest contract version this binary runs against.
	minAPIVersion = pluginAPIVersion
	// minDatumctlVersion is the first datumctl that applies its own leading flags, as in
	// "datumctl --project P iam issuer list", to the context it passes a plugin.
	// datumctl compares it as semver, which needs the leading "v"; without it, the check is skipped.
	minDatumctlVersion = "v0.23.0"
	// iamGroupVersion is the API this plugin talks to; shown by `version`, never in the manifest.
	iamGroupVersion = "iam.miloapis.com/v1alpha1"
)

// pluginVersion is the release version, "0.0.0" for a local build. The release sets it with
// -ldflags "-X main.pluginVersion=<version>", so it is a variable.
var pluginVersion = "0.0.0"

// pluginManifest is what datumctl reads through --plugin-manifest.
func pluginManifest() plugin.Manifest {
	return plugin.Manifest{
		Name:               pluginName,
		Version:            pluginVersion,
		Description:        pluginDescription,
		APIVersion:         pluginAPIVersion,
		MinAPIVersion:      minAPIVersion,
		MinDatumctlVersion: minDatumctlVersion,
	}
}
