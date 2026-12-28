package main

import (
	"errors"
	"fmt"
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
	onEveryPatch(fs, func() {
		if !done {
			done = true
			change()
		}
	})
}

func onEveryPatch(fs *fakeServer, change func()) {
	fs.client.PrependReactor("patch", "workloadidentityissuers", func(clienttesting.Action) (bool, runtime.Object, error) {
		change()
		return false, nil, nil
	})
}

// rewrite stores the issuer called name again after change, under a new resourceVersion.
func rewrite(fs *fakeServer, name string, change func(u *unstructured.Unstructured)) {
	u := fs.get(name).DeepCopy()
	change(u)
	u.SetResourceVersion(fs.nextRV())
	_ = fs.client.Tracker().Update(issuerGVR, u, "")
}

// enable patches the issuer it read, by its resourceVersion. So one recreated or edited since the read, whose spec
// nobody looked at, is never enabled; a status write only means reading again. --force skips the check for another
// issuer with the same address, and none of this.
func TestEnableEnablesOnlyTheIssuerItRead(t *testing.T) {
	statusWrite := func(fs *fakeServer) { rewrite(fs, "new", func(*unstructured.Unstructured) {}) }
	for _, tc := range []struct {
		name     string
		change   func(fs *fakeServer)
		every    bool
		wantCode int
		want     string
		patches  int
	}{
		{"recreated", func(fs *fakeServer) {
			_ = fs.client.Tracker().Delete(issuerGVR, "", "new")
			b := disabledIssuer(newIssuer("new", twinURI, sourceDiscovery))
			b.SetUID("uid-replacement")
			b.SetResourceVersion(fs.nextRV())
			_ = fs.client.Tracker().Create(issuerGVR, b, "")
		}, false, exitConflict, "deleted and recreated while it was being enabled; nothing was enabled", 1},
		{"edited", func(fs *fakeServer) {
			rewrite(fs, "new", func(u *unstructured.Unstructured) {
				_ = unstructured.SetNestedStringMap(u.Object, map[string]string{"team": "other"}, "spec", "requiredClaims")
				u.SetGeneration(u.GetGeneration() + 1)
			})
		}, false, exitConflict, "changed while it was being enabled (generation 1, now 2); nothing was enabled", 1},
		{"a status write", statusWrite, false, exitOK, "", 2},
		{"status writes without end", statusWrite, true, exitConflict, "kept changing while it was being enabled; nothing was enabled", 3},
		{"deleted", func(fs *fakeServer) { _ = fs.client.Tracker().Delete(issuerGVR, "", "new") }, false, exitNotFound, "", 1},
	} {
		for _, force := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, force %v", tc.name, force), func(t *testing.T) {
				fs := newFakeServer(t, disabledIssuer(newIssuer("new", twinURI, sourceDiscovery)))
				hook := onFirstPatch
				if tc.every {
					hook = onEveryPatch
				}
				hook(fs, func() { tc.change(fs) })
				args := []string{"issuer", "enable", "new", "--no-wait"}
				if force {
					args = append(args, "--force")
				}
				err := newTestApp(fs, "").run(args...)
				if exitCode(err) != tc.wantCode || (tc.want != "" && !strings.Contains(err.Error(), tc.want)) {
					t.Fatalf("got exit %d, %v", exitCode(err), err)
				}
				if n := wrote(fs, "patch"); n != tc.patches {
					t.Errorf("sent %d patches, want %d", n, tc.patches)
				}
				if tc.wantCode != exitNotFound && specDisabled(fs.get("new")) != (tc.wantCode != exitOK) {
					t.Errorf("disabled is %v after exit %d", specDisabled(fs.get("new")), exitCode(err))
				}
				if n := wrote(fs, "list"); force && n != 0 {
					t.Errorf("--force listed the issuers %d times", n)
				}
			})
		}
	}
}

// Without a resourceVersion the patch would carry no precondition, so nothing is sent.
func TestEnableNeedsAResourceVersion(t *testing.T) {
	for _, args := range [][]string{{"issuer", "enable", "new", "--no-wait"}, {"issuer", "enable", "new", "--no-wait", "--force"}} {
		u := disabledIssuer(newIssuer("new", twinURI, sourceDiscovery))
		u.SetResourceVersion("")
		fs := newFakeServer(t, u)
		if err := newTestApp(fs, "").run(args...); exitCode(err) != exitError || wrote(fs, "patch") != 0 {
			t.Errorf("%v: got %v after %d patches", args, err, wrote(fs, "patch"))
		}
	}
}

// Disabling is the way to stop an issuer in a hurry: one write, and nothing read first.
func TestDisableReadsNothingFirst(t *testing.T) {
	fs := newFakeServer(t, newIssuer("ci", twinURI, sourceDiscovery))
	if err := newTestApp(fs, "").run("issuer", "disable", "ci", "--no-wait"); err != nil {
		t.Fatal(err)
	}
	if got := fs.client.Actions(); len(got) != 1 || got[0].GetVerb() != "patch" {
		t.Errorf("sent %v", got)
	}
}

// A service that uses the issuers can refuse a change to one, over a permission its own roles give. enable shows the
// server's reason. A write that carries keys hides it, so its advice must not say the issuer role is all there is.
func TestARefusalByAPolicySaysWhereToLook(t *testing.T) {
	const reason = "example.use on the project is required to change an issuer"
	refuse := func(fs *fakeServer) {
		fs.client.PrependReactor("patch", "workloadidentityissuers", func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(issuerGVR.GroupResource(), "ci", errors.New(reason))
		})
	}
	for _, args := range [][]string{{"issuer", "enable", "ci"}, {"issuer", "enable", "ci", "--force"}} {
		fs := newFakeServer(t, disabledIssuer(newIssuer("ci", twinURI, sourceInline)))
		refuse(fs)
		if ce := toCLIError(newTestApp(fs, "").run(args...)); ce.code != exitForbidden || !strings.Contains(ce.msg, reason) {
			t.Errorf("%v: got %d %q", args, ce.code, ce.msg)
		}
	}
	fs := newFakeServer(t, newIssuer("ci", twinURI, sourceInline))
	refuse(fs)
	ce := toCLIError(newTestApp(fs, "").run("issuer", "set-keys", "ci", "--keys-file", writeFile(t, testKeySet(t, "k1"))))
	if ce.code != exitForbidden || strings.Contains(ce.msg+ce.fix, reason) || !strings.Contains(ce.fix, "a permission of its own") {
		t.Errorf("set-keys: got %d %q, fix %q", ce.code, ce.msg, ce.fix)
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
