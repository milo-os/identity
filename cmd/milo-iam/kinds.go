package main

import "k8s.io/apimachinery/pkg/runtime/schema"

// kind describes one of the plugin's API kinds to the helpers they share: output, errors and waits.
type kind struct {
	gvr schema.GroupVersionResource
	// noun names one object in messages: "issuer".
	noun string
	// resource names it in -o name output: "workloadidentityissuer".
	resource string
	// command is its command word: "issuer".
	command string
	// plural names the API in messages: "workload identity issuers".
	plural string
	// serving says what a control plane needs to serve the API, for a 404 on it.
	serving string
}

var (
	kindIssuer = kind{
		gvr: issuerGVR, noun: "issuer", resource: "workloadidentityissuer", command: "issuer",
		plural:  "workload identity issuers",
		serving: "check the project and the control plane: the issuer API needs a release that includes it.",
	}
)
