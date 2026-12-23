package main

import (
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clienttesting "k8s.io/client-go/testing"
)

const twinURI = "https://oidc.build.example.com"

// wrote counts the writes of verb the fake server saw.
func wrote(fs *fakeServer, verb string) int {
	n := 0
	for _, a := range fs.client.Actions() {
		if a.GetVerb() == verb {
			n++
		}
	}
	return n
}

func disabledIssuer(u *unstructured.Unstructured) *unstructured.Unstructured {
	_ = unstructured.SetNestedField(u.Object, true, "spec", "disabled")
	return u
}

func deletingIssuer(u *unstructured.Unstructured) *unstructured.Unstructured {
	_ = unstructured.SetNestedField(u.Object, testNow.Format("2006-01-02T15:04:05Z"), "metadata", "deletionTimestamp")
	return u
}

// Consumers leave out both of two enabled issuers with one address, so create refuses an enabled one's address,
// names it, and sends nothing.
func TestCreateRefusesAnEnabledIssuersAddress(t *testing.T) {
	fs := newFakeServer(t, newIssuer("old", twinURI, sourceDiscovery))
	err := newTestApp(fs, "").run("issuer", "create", "new", "--issuer-url", twinURI)
	ce := toCLIError(err)
	if ce.code != exitConflict || !strings.Contains(ce.msg, "issuer old in project acme-prod already has the address "+twinURI) ||
		!strings.Contains(ce.fix, "datumctl iam issuer disable old --project acme-prod") || !strings.Contains(ce.fix, "--force") {
		t.Errorf("got %d %q, fix %q", ce.code, ce.msg, ce.fix)
	}
	if n := wrote(fs, "create"); n != 0 {
		t.Errorf("sent %d creates", n)
	}
}

// A disabled issuer is no rival, so an issuer can be replaced: create goes ahead and says so.
func TestCreateBesideADisabledIssuerSaysSo(t *testing.T) {
	fs := newFakeServer(t, disabledIssuer(newIssuer("old", twinURI, sourceDiscovery)))
	ta := newTestApp(fs, "")
	if err := ta.run("issuer", "create", "new", "--issuer-url", twinURI); err != nil {
		t.Fatal(err)
	}
	if fs.get("new") == nil || !strings.Contains(ta.err.String(), "Note: issuer old has the same address and is disabled") {
		t.Errorf("created %v; stderr %q", fs.get("new") != nil, ta.err.String())
	}
}

// Addresses are compared exactly, as consumers compare them; an issuer being deleted is no rival.
func TestCreateComparesAddressesAsConsumersDo(t *testing.T) {
	fs := newFakeServer(t,
		newIssuer("slash", twinURI+"/", sourceDiscovery),
		deletingIssuer(newIssuer("going", twinURI, sourceDiscovery)))
	ta := newTestApp(fs, "")
	if err := ta.run("issuer", "create", "new", "--issuer-url", twinURI); err != nil {
		t.Fatal(err)
	}
	if ta.err.Len() != 0 {
		t.Errorf("stderr %q", ta.err.String())
	}
}

func TestCreateForceSkipsTheCheck(t *testing.T) {
	fs := newFakeServer(t, newIssuer("old", twinURI, sourceDiscovery))
	if err := newTestApp(fs, "").run("issuer", "create", "new", "--issuer-url", twinURI, "--force"); err != nil {
		t.Fatal(err)
	}
	if fs.get("new") == nil || wrote(fs, "list") != 0 {
		t.Errorf("created %v after %d lists", fs.get("new") != nil, wrote(fs, "list"))
	}
}

// A check that can't read the issuers fails the command rather than passing silently; --force still creates.
func TestCreateFailsWhenItCannotCheck(t *testing.T) {
	fs := newFakeServer(t)
	fs.client.PrependReactor("list", "workloadidentityissuers", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "iam.miloapis.com", Resource: "workloadidentityissuers"}, "", nil)
	})
	ce := toCLIError(newTestApp(fs, "").run("issuer", "create", "new", "--issuer-url", twinURI))
	if ce.code != exitForbidden || !strings.Contains(ce.msg, "cannot read the project's issuers") || !strings.Contains(ce.fix, "--force") {
		t.Errorf("got %d %q, fix %q", ce.code, ce.msg, ce.fix)
	}
	if n := wrote(fs, "create"); n != 0 {
		t.Errorf("sent %d creates", n)
	}
	if err := newTestApp(fs, "").run("issuer", "create", "new", "--issuer-url", twinURI, "--force"); err != nil {
		t.Errorf("--force: %v", err)
	}
}

func TestCreateDryRunSaysItDidNotCheck(t *testing.T) {
	fs := newFakeServer(t, newIssuer("old", twinURI, sourceDiscovery))
	ta := newTestApp(fs, "")
	if err := ta.run("issuer", "create", "new", "--issuer-url", twinURI, "--dry-run"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ta.err.String(), "no other issuer was checked") || len(fs.client.Actions()) != 0 {
		t.Errorf("stderr %q after %d requests", ta.err.String(), len(fs.client.Actions()))
	}
}

// Two issuers with one address can still come from elsewhere, such as an applied file, so enable refuses while the
// other is enabled, and --force enables anyway.
func TestEnableRefusesAnEnabledIssuersAddress(t *testing.T) {
	fs := newFakeServer(t, newIssuer("old", twinURI, sourceDiscovery), disabledIssuer(newIssuer("new", twinURI, sourceDiscovery)))
	ce := toCLIError(newTestApp(fs, "").run("issuer", "enable", "new", "--no-wait"))
	if ce.code != exitConflict || !strings.Contains(ce.msg, "issuer old in project acme-prod already has the address") {
		t.Errorf("got %d %q", ce.code, ce.msg)
	}
	if n := wrote(fs, "patch"); n != 0 || !specDisabled(fs.get("new")) {
		t.Errorf("sent %d patches", n)
	}
	if err := newTestApp(fs, "").run("issuer", "enable", "new", "--no-wait", "--force"); err != nil || specDisabled(fs.get("new")) {
		t.Errorf("--force: %v, still disabled %v", err, specDisabled(fs.get("new")))
	}
}

// Disabling never waits on the check, and enabling beside a disabled twin is no conflict.
func TestDisableAndEnableBesideADisabledTwin(t *testing.T) {
	fs := newFakeServer(t, newIssuer("old", twinURI, sourceDiscovery), newIssuer("new", twinURI, sourceDiscovery))
	if err := newTestApp(fs, "").run("issuer", "disable", "old", "--no-wait"); err != nil {
		t.Fatal(err)
	}
	if n := wrote(fs, "list"); n != 0 {
		t.Errorf("disable listed issuers %d times", n)
	}
	if err := newTestApp(fs, "").run("issuer", "disable", "new", "--no-wait"); err != nil {
		t.Fatal(err)
	}
	if err := newTestApp(fs, "").run("issuer", "enable", "new", "--no-wait"); err != nil {
		t.Errorf("enable beside a disabled twin: %v", err)
	}
}

// onFirstPatch runs change once, just before the fake server handles the first patch, as a write by someone else
// between enable's read and its patch.
func onFirstPatch(fs *fakeServer, change func()) {
	done := false
	fs.client.PrependReactor("patch", "workloadidentityissuers", func(clienttesting.Action) (bool, runtime.Object, error) {
		if !done {
			done = true
			change()
		}
		return false, nil, nil
	})
}

// enable checks one issuer and patches it by its resourceVersion, so an issuer created under the name after the
// check, unchecked, is never enabled.
func TestEnableEnablesOnlyTheIssuerItChecked(t *testing.T) {
	fs := newFakeServer(t, disabledIssuer(newIssuer("new", twinURI, sourceDiscovery)))
	onFirstPatch(fs, func() {
		_ = fs.client.Tracker().Delete(issuerGVR, "", "new")
		b := disabledIssuer(newIssuer("new", twinURI, sourceDiscovery))
		b.SetUID("uid-replacement")
		b.SetResourceVersion(fs.nextRV())
		_ = fs.client.Tracker().Create(issuerGVR, b, "")
	})
	ce := toCLIError(newTestApp(fs, "").run("issuer", "enable", "new", "--no-wait"))
	if ce.code != exitConflict || !strings.Contains(ce.msg, "deleted and recreated while it was being enabled") {
		t.Fatalf("got %d %q", ce.code, ce.msg)
	}
	if got := fs.get("new"); got.GetUID() != "uid-replacement" || !specDisabled(got) {
		t.Errorf("the replacement: uid %s, disabled %v", got.GetUID(), specDisabled(got))
	}
}

// A write that leaves the issuer the same one, such as the controller's status, only means reading again.
func TestEnableReadsAgainAfterAStatusWrite(t *testing.T) {
	fs := newFakeServer(t, disabledIssuer(newIssuer("new", twinURI, sourceDiscovery)))
	onFirstPatch(fs, func() {
		u := fs.get("new").DeepCopy()
		u.SetResourceVersion(fs.nextRV())
		_ = fs.client.Tracker().Update(issuerGVR, u, "")
	})
	if err := newTestApp(fs, "").run("issuer", "enable", "new", "--no-wait"); err != nil {
		t.Fatal(err)
	}
	if specDisabled(fs.get("new")) {
		t.Errorf("still disabled")
	}
}

func TestEnableAMissingIssuerPatchesNothing(t *testing.T) {
	fs := newFakeServer(t)
	if code := exitCode(newTestApp(fs, "").run("issuer", "enable", "nope", "--no-wait")); code != exitNotFound {
		t.Errorf("exit %d", code)
	}
	if n := wrote(fs, "patch"); n != 0 {
		t.Errorf("sent %d patches", n)
	}
}
