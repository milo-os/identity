package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/apimachinery/pkg/watch"
	clienttesting "k8s.io/client-go/testing"
)

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// ---------------------------------------------------------------------------
// create
// ---------------------------------------------------------------------------

func TestCreateSendsEachKeySource(t *testing.T) {
	keys := testKeySet(t, "k1")
	file := writeFile(t, keys)
	cases := []struct {
		name string
		args []string
		want map[string]any
	}{
		{"discovery by default", nil, map[string]any{"source": "Discovery"}},
		{"discovery named", []string{"--discovery"}, map[string]any{"source": "Discovery"}},
		{"a key set URL", []string{"--jwks-url", "https://keys.example.com/jwks"},
			map[string]any{"source": "ExplicitURL", "explicitUrl": "https://keys.example.com/jwks"}},
		{"pasted keys", []string{"--keys-file", file}, map[string]any{"source": "Inline", "inline": keys}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := newFakeServer(t)
			ta := newTestApp(fs, "")
			args := append([]string{"issuer", "create", "ci", "--issuer-url", "https://ci.example.com"}, tc.args...)
			if err := ta.run(args...); err != nil {
				t.Fatal(err)
			}
			got, _, _ := unstructured.NestedMap(fs.get("ci").Object, "spec", "oidc", "jwks")
			if !equalJSON(got, tc.want) {
				t.Errorf("jwks %v, want %v", got, tc.want)
			}
			if uri := issuerURI(fs.get("ci")); uri != "https://ci.example.com" {
				t.Errorf("issuerUri %q", uri)
			}
			if !strings.Contains(ta.out.String(), "Issuer ci registered in project acme-prod.") {
				t.Errorf("output %q", ta.out.String())
			}
		})
	}
}

func TestCreateClaimsAndLifetime(t *testing.T) {
	fs := newFakeServer(t)
	ta := newTestApp(fs, "")
	err := ta.run("issuer", "create", "ci", "--issuer-url", "https://ci.example.com",
		"--required-claim", "repository_owner_id=1234", "--required-claim", "environment=prod=blue", "--max-token-lifetime", "1h")
	if err != nil {
		t.Fatal(err)
	}
	spec := fs.get("ci").Object["spec"].(map[string]any)
	if !equalJSON(spec["requiredClaims"], map[string]any{"repository_owner_id": "1234", "environment": "prod=blue"}) {
		t.Errorf("requiredClaims %v", spec["requiredClaims"])
	}
	if spec["maxTokenLifetime"] != "1h0m0s" {
		t.Errorf("maxTokenLifetime %v", spec["maxTokenLifetime"])
	}
}

func TestCreateRefusesBadInputBeforeSending(t *testing.T) {
	file := writeFile(t, `{"keys":[{"kty":"RSA","n":"sXch","e":"AQAB","d":"`+fakeSecret+`"}]}`)
	cases := map[string][]string{
		"two key sources":       {"--discovery", "--jwks-url", "https://k.example.com"},
		"a private key":         {"--keys-file", file},
		"a claim without =":     {"--required-claim", "sub"},
		"a claim named twice":   {"--required-claim", "a=1", "--required-claim", "a=2"},
		"a lifetime of zero":    {"--max-token-lifetime", "0s"},
		"a name that isn't DNS": nil,
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			fs := newFakeServer(t)
			ta := newTestApp(fs, "")
			issuerName := "ci"
			if extra == nil {
				issuerName = "CI_Issuer"
			}
			err := ta.run(append([]string{"issuer", "create", issuerName, "--issuer-url", "https://ci.example.com"}, extra...)...)
			if exitCode(err) != exitUsage {
				t.Fatalf("got %v, want a usage error", err)
			}
			if strings.Contains(err.Error(), fakeSecret) {
				t.Errorf("the error repeats the key file: %v", err)
			}
			for _, a := range fs.client.Actions() {
				if a.GetVerb() == "create" {
					t.Errorf("sent a create despite the error")
				}
			}
		})
	}
}

func TestCreateRequiresTheIssuerURL(t *testing.T) {
	ta := newTestApp(newFakeServer(t), "")
	if err := ta.run("issuer", "create", "ci"); exitCode(err) != exitUsage || !strings.Contains(err.Error(), "--issuer-url") {
		t.Errorf("got %v, want a usage error naming --issuer-url", err)
	}
}

func TestCreateAcceptsTheIssuerURIAlias(t *testing.T) {
	for name, args := range map[string][]string{
		"the alias alone":      {"--issuer-uri", "https://ci.example.com"},
		"both, the same value": {"--issuer-url", "https://ci.example.com", "--issuer-uri", "https://ci.example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			fs := newFakeServer(t)
			if err := newTestApp(fs, "").run(append([]string{"issuer", "create", "ci"}, args...)...); err != nil {
				t.Fatal(err)
			}
			if uri := issuerURI(fs.get("ci")); uri != "https://ci.example.com" {
				t.Errorf("issuerUri %q", uri)
			}
		})
	}
}

func TestCreateRefusesTwoDifferentIssuerURLs(t *testing.T) {
	fs := newFakeServer(t)
	err := newTestApp(fs, "").run("issuer", "create", "ci", "--issuer-url", "https://ci.example.com",
		"--issuer-uri", "https://other.example.com")
	if exitCode(err) != exitUsage || !strings.Contains(err.Error(), "different addresses") {
		t.Errorf("got %v", err)
	}
	if len(fs.client.Actions()) != 0 {
		t.Errorf("sent %d requests", len(fs.client.Actions()))
	}
}

func TestCreateHelpShowsOnlyTheIssuerURL(t *testing.T) {
	ta := newTestApp(newFakeServer(t), "")
	if err := ta.run("issuer", "create", "--help"); err != nil {
		t.Fatal(err)
	}
	if out := ta.out.String(); !strings.Contains(out, "--issuer-url") || strings.Contains(out, "--issuer-uri") {
		t.Errorf("help %q", out)
	}
}

func TestCreateDryRunPrintsAndSendsNothing(t *testing.T) {
	fs := newFakeServer(t)
	ta := newTestApp(fs, "")
	if err := ta.run("issuer", "create", "ci", "--issuer-url", "https://ci.example.com", "--dry-run"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"kind: WorkloadIdentityIssuer", "apiVersion: iam.miloapis.com/v1alpha1", "source: Discovery"} {
		if !strings.Contains(ta.out.String(), want) {
			t.Errorf("dry run output lacks %q:\n%s", want, ta.out.String())
		}
	}
	if n := len(fs.client.Actions()); n != 0 {
		t.Errorf("dry run made %d requests", n)
	}
}

func TestCreateAnExistingName(t *testing.T) {
	ta := newTestApp(newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceDiscovery)), "")
	err := ta.run("issuer", "create", "ci", "--issuer-url", "https://ci.example.com")
	if exitCode(err) != exitConflict || !strings.Contains(err.Error(), `"ci" already exists in project acme-prod`) {
		t.Errorf("got %v", err)
	}
}

func TestCreateWait(t *testing.T) {
	keys := testKeySet(t, "k1")
	file := writeFile(t, keys)
	args := []string{"issuer", "create", "ci", "--issuer-url", "https://ci.example.com", "--keys-file", file, "--wait"}

	t.Run("Ready", func(t *testing.T) {
		fs := newFakeServer(t)
		fs.controller = reportReady("")
		ta := newTestApp(fs, "")
		if err := ta.run(args...); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(ta.out.String(), "registered in project acme-prod and Ready, publishing 1 key(s): k1") {
			t.Errorf("output %q", ta.out.String())
		}
	})
	t.Run("not Ready", func(t *testing.T) {
		fs := newFakeServer(t)
		fs.controller = reportNotReady("NoUsableKeys", "no key is usable: k1 is too small")
		ta := newTestApp(fs, "")
		err := ta.run(args...)
		ce := toCLIError(err)
		if ce.code != exitNotReady || !strings.Contains(ce.msg, "NoUsableKeys: no key is usable") ||
			!strings.Contains(ce.fix, "datumctl iam issuer set-keys ci --keys-file FILE") {
			t.Errorf("got %d %q fix %q", ce.code, ce.msg, ce.fix)
		}
	})
	t.Run("no controller", func(t *testing.T) {
		fs := newFakeServer(t)
		fs.client.PrependWatchReactor("workloadidentityissuers", func(clienttesting.Action) (bool, watch.Interface, error) {
			return true, watch.NewFake(), nil
		})
		ta := newTestApp(fs, "")
		err := ta.run(append(args, "--timeout", "300ms")...)
		ce := toCLIError(err)
		if ce.code != exitTimeout || !strings.Contains(ce.msg, "was written (generation 1)") ||
			!strings.Contains(ce.msg, "still describes generation 0") {
			t.Errorf("got %d %q", ce.code, ce.msg)
		}
	})
}

// ---------------------------------------------------------------------------
// list
// ---------------------------------------------------------------------------

func TestListTable(t *testing.T) {
	ready := withStatus(newIssuer("build", "https://oidc.build.example.com", sourceInline), testKeySet(t, "k1"),
		"Ready=True/KeySetVerified", "DomainVerified=False/NoVerifiedDomain")
	idle := withStatus(newIssuer("okta", "https://login.example.com", sourceDiscovery), "",
		"Ready=False/KeySourceNotSupported", "DomainVerified=False/NoVerifiedDomain")
	pending := newIssuer("new", "https://new.example.com", sourceExplicitURL)
	ta := newTestApp(newFakeServer(t, ready, idle, pending), "")
	if err := ta.run("issuer", "list"); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(ta.out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("want a header and 3 rows:\n%s", ta.out.String())
	}
	for i, want := range [][]string{
		{"NAME", "ISSUER", "READY", "DOMAIN", "SOURCE", "KEYS", "LAST FETCH", "AGE"},
		{"build", "https://oidc.build.example.com", "True", "NoVerifiedDomain", "Inline", "1", "-", "2h"},
		{"new", "https://new.example.com", "Pending", "-", "ExplicitURL", "0", "-", "2h"},
		{"okta", "https://login.example.com", "KeySourceNotSupported", "NoVerifiedDomain", "Discovery", "0"},
	} {
		for _, cell := range want {
			if !strings.Contains(lines[i], cell) {
				t.Errorf("line %d %q lacks %q", i, lines[i], cell)
			}
		}
	}
}

// An InUse condition, which older controllers wrote, is never shown: nothing an issuer does depends on it.
func TestListShowsNoInUse(t *testing.T) {
	old := withStatus(newIssuer("build", "https://oidc.build.example.com", sourceInline), "",
		"Ready=True/KeySetVerified", "InUse=True/NetworkRuleEnabled")
	ta := newTestApp(newFakeServer(t, old), "")
	if err := ta.run("issuer", "list"); err != nil {
		t.Fatal(err)
	}
	header := strings.SplitN(ta.out.String(), "\n", 2)[0]
	if strings.Contains(header, "IN USE") || !strings.Contains(header, "SOURCE") {
		t.Errorf("header %q", header)
	}
	if h, line := (watchLayout{}).header(), (watchLayout{}).line(old, false); strings.Contains(h, "IN USE") ||
		!strings.Contains(line, "Inline") {
		t.Errorf("watch header %q, line %q", h, line)
	}
	ta = newTestApp(newFakeServer(t, old), "")
	if err := ta.run("issuer", "show", "build"); err != nil || strings.Contains(ta.out.String(), "InUse") {
		t.Errorf("show: %v\n%s", err, ta.out.String())
	}
}

func TestListEmptyAndJSON(t *testing.T) {
	ta := newTestApp(newFakeServer(t), "")
	if err := ta.run("issuer", "list"); err != nil {
		t.Fatal(err)
	}
	if ta.out.Len() != 0 || !strings.Contains(ta.err.String(), "No issuers in project acme-prod.") {
		t.Errorf("out %q err %q", ta.out.String(), ta.err.String())
	}

	ta = newTestApp(newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceDiscovery)), "")
	if err := ta.run("issuer", "list", "-o", "json"); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(ta.out.Bytes(), &list); err != nil || len(list.Items) != 1 {
		t.Errorf("JSON list: %v\n%s", err, ta.out.String())
	}
}

func TestListWatchPrintsALinePerChange(t *testing.T) {
	fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceInline))
	events := watch.NewFake()
	fs.client.PrependWatchReactor("workloadidentityissuers", func(clienttesting.Action) (bool, watch.Interface, error) {
		return true, events, nil
	})
	ta := newTestApp(fs, "")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		root := buildRoot(ta.app)
		root.SetArgs([]string{"issuer", "list", "--watch"})
		done <- root.ExecuteContext(ctx)
	}()
	readyNow := withStatus(newIssuer("ci", "https://ci.example.com", sourceInline), testKeySet(t, "k1"), "Ready=True/KeySetVerified")
	events.Modify(readyNow)
	events.Modify(readyNow.DeepCopy()) // no change: no line
	events.Delete(readyNow.DeepCopy())
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("an interrupted watch should end cleanly: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(ta.out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("want a header and 3 lines (pending, ready, deleted):\n%s", ta.out.String())
	}
	for i, want := range []string{"Pending", "True", "Deleted"} {
		if !strings.Contains(lines[i+1], want) || !strings.Contains(lines[i+1], "ci") {
			t.Errorf("line %d %q lacks %q", i+1, lines[i+1], want)
		}
	}
	if !strings.Contains(lines[2], "k1") {
		t.Errorf("the Ready line should name the key: %q", lines[2])
	}
}

// ---------------------------------------------------------------------------
// show
// ---------------------------------------------------------------------------

func TestShowExplainsEachState(t *testing.T) {
	behindSpec := withStatus(newIssuer("ci", "https://ci.example.com", sourceInline), "", "Ready=True/KeySetVerified")
	behindSpec.SetGeneration(2)
	cases := []struct {
		name   string
		issuer *unstructured.Unstructured
		want   []string
	}{
		{"an older controller's idle fetching", withStatus(newIssuer("ci", "https://ci.example.com", sourceDiscovery), "",
			"Ready=False/NotInUse"), []string{"State:", "NotInUse", "See the Ready condition's message."}},
		{"a control plane that doesn't fetch keys", withStatus(newIssuer("ci", "https://ci.example.com", sourceDiscovery), "",
			"Ready=False/KeySourceNotSupported"), []string{"key fetching is off", "keeps its UID, required claims and token lifetime",
			"stops following its own key rotation",
			"datumctl iam issuer set-keys ci --keys-file FILE --switch-to-inline --project acme-prod"}},
		{"status behind the spec", behindSpec, []string{"status describes 1", "hasn't reported on the latest change"}},
		{"an unknown reason", withStatus(newIssuer("ci", "https://ci.example.com", sourceDiscovery), "",
			"Ready=False/SomethingNew"), []string{"See the Ready condition's message."}},
		{"published keys", withStatus(newIssuer("ci", "https://ci.example.com", sourceInline), testKeySet(t, "k1"),
			"Ready=True/KeySetVerified", "DomainVerified=True/DomainVerified"), []string{"k1", "RSA", "2048 bits", "1 (key set generation"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ta := newTestApp(newFakeServer(t, tc.issuer), "")
			if err := ta.run("issuer", "show", "ci"); err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.want {
				if !strings.Contains(ta.out.String(), want) {
					t.Errorf("output lacks %q:\n%s", want, ta.out.String())
				}
			}
		})
	}
}

// The next step for a Ready issuer: a failed refresh whose keys are kept, and nothing for a host that isn't a verified
// Domain, which the issuer doesn't need and a provider's host can't have.
func TestShowNextStepForReadyIssuers(t *testing.T) {
	unverified := func(src string, conds ...string) *unstructured.Unstructured {
		return withStatus(newIssuer("ci", "https://ci.example.com", src), testKeySet(t, "k1"),
			append([]string{"DomainVerified=False/NoVerifiedDomain"}, conds...)...)
	}
	cases := []struct {
		name          string
		issuer        *unstructured.Unstructured
		want, notWant []string
	}{
		{"a provider's host, fetched", unverified(sourceDiscovery, "Ready=True/KeySetVerified"),
			[]string{"NoVerifiedDomain"}, []string{"Next step", "Domain for", "network"}},
		{"pasted keys, unverified host", unverified(sourceInline, "Ready=True/KeySetVerified"),
			[]string{"NoVerifiedDomain"}, []string{"Next step", "Domain for"}},
		{"discovery failed, keys kept", unverified(sourceDiscovery, "Ready=True/DiscoveryFailed"),
			[]string{"The last refresh of its keys failed", "until the time the Ready message gives"},
			[]string{"Domain for", "24 hours", "--switch-to-inline"}},
		{"another issuer named, keys kept", unverified(sourceDiscovery, "Ready=True/DiscoveryIssuerMismatch"),
			[]string{"The last refresh of its keys failed"}, []string{"Domain for"}},
		{"the key fetch failed, or fetching is off, keys kept", unverified(sourceDiscovery, "Ready=True/KeySetFetchFailed"),
			[]string{"The last refresh of its keys failed", "Where key fetching is off, paste its keys before then",
				"datumctl iam issuer set-keys ci --keys-file FILE --switch-to-inline --project acme-prod"},
			[]string{"Domain for", "24 hours", "issuer delete"}},
		{"keys expired, or fetching off and the fetched keys ran out", withStatus(newIssuer("ci", "https://ci.example.com", sourceDiscovery), "",
			"Ready=False/KeySetStale"),
			[]string{"longer than the controller keeps a key set", "the next successful fetch restores them",
				"Where key fetching is off, there is no next fetch",
				"datumctl iam issuer set-keys ci --keys-file FILE --switch-to-inline --project acme-prod"},
			[]string{"24 hours", "issuer delete"}},
		{"an older control plane", withStatus(newIssuer("ci", "https://ci.example.com", sourceDiscovery), "",
			"Ready=False/KeySourceNotSupported"), []string{"Key set URL:", "--keys-file"}, []string{"Last attempt", "InUse"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ta := newTestApp(newFakeServer(t, tc.issuer), "")
			if err := ta.run("issuer", "show", "ci"); err != nil {
				t.Fatal(err)
			}
			out := ta.out.String()
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q:\n%s", want, out)
				}
			}
			for _, not := range tc.notWant {
				if strings.Contains(out, not) {
					t.Errorf("output has %q:\n%s", not, out)
				}
			}
		})
	}
}

// A disable the controller hasn't reported on yet says so first, rather than claiming tokens are already refused.
func TestShowPutsLagBeforeDisabled(t *testing.T) {
	u := withStatus(newIssuer("ci", "https://ci.example.com", sourceInline), "", "Ready=True/KeySetVerified")
	_ = unstructured.SetNestedField(u.Object, true, "spec", "disabled")
	u.SetGeneration(2)
	ta := newTestApp(newFakeServer(t, u), "")
	if err := ta.run("issuer", "show", "ci"); err != nil {
		t.Fatal(err)
	}
	if out := ta.out.String(); !strings.Contains(out, "hasn't reported on the latest change") || strings.Contains(out, "refuse its tokens") {
		t.Errorf("output:\n%s", out)
	}
}

func TestShowNeverPrintsKeyMaterial(t *testing.T) {
	keys := testKeySet(t, "k1")
	var doc struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal([]byte(keys), &doc); err != nil {
		t.Fatal(err)
	}
	ta := newTestApp(newFakeServer(t, withStatus(newIssuer("ci", "https://ci.example.com", sourceInline), keys, "Ready=True/KeySetVerified")), "")
	if err := ta.run("issuer", "show", "ci"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ta.out.String(), doc.Keys[0]["n"]) {
		t.Error("show printed a key's modulus")
	}
}

func TestShowAMissingIssuer(t *testing.T) {
	ta := newTestApp(newFakeServer(t), "")
	err := ta.run("issuer", "show", "nope")
	if exitCode(err) != exitNotFound || !strings.Contains(err.Error(), `no issuer "nope" in project acme-prod`) {
		t.Errorf("got %v", err)
	}
}

// ---------------------------------------------------------------------------
// disable, enable
// ---------------------------------------------------------------------------

func TestDisableAndEnable(t *testing.T) {
	fs := newFakeServer(t, withStatus(newIssuer("ci", "https://ci.example.com", sourceInline), "", "Ready=True/KeySetVerified"))
	fs.controller = reportReady(testKeySet(t, "k1"))
	ta := newTestApp(fs, "")
	if err := ta.run("issuer", "disable", "ci"); err != nil {
		t.Fatal(err)
	}
	u := fs.get("ci")
	if !specDisabled(u) || u.GetGeneration() != 2 {
		t.Fatalf("disabled %v, generation %d", specDisabled(u), u.GetGeneration())
	}
	if !strings.Contains(ta.out.String(), "Issuer ci is disabled.") {
		t.Errorf("output %q", ta.out.String())
	}

	ta = newTestApp(fs, "")
	if err := ta.run("issuer", "enable", "ci"); err != nil {
		t.Fatal(err)
	}
	if u := fs.get("ci"); specDisabled(u) || u.GetGeneration() != 3 {
		t.Fatalf("after enable: disabled %v, generation %d", specDisabled(u), u.GetGeneration())
	}
	if !strings.Contains(ta.out.String(), "Issuer ci is enabled and Ready.") {
		t.Errorf("output %q", ta.out.String())
	}
}

// Disabling a disabled issuer changes nothing, so the generation stays and the wait is already satisfied.
func TestDisableTwice(t *testing.T) {
	fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceInline))
	fs.controller = reportReady("")
	ta := newTestApp(fs, "")
	for range 2 {
		if err := ta.run("issuer", "disable", "ci"); err != nil {
			t.Fatal(err)
		}
	}
	if g := fs.get("ci").GetGeneration(); g != 2 {
		t.Errorf("generation %d, want 2", g)
	}
}

func TestEnableReportsWhyItIsNotReady(t *testing.T) {
	disabled := newIssuer("ci", "https://ci.example.com", sourceDiscovery)
	_ = unstructured.SetNestedField(disabled.Object, true, "spec", "disabled")
	fs := newFakeServer(t, disabled)
	fs.controller = reportNotReady("KeySourceNotSupported", "key fetching is turned off on this controller; use an inline key set")
	ta := newTestApp(fs, "")
	if err := ta.run("issuer", "enable", "ci"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ta.out.String(), "enabled, but not Ready (KeySourceNotSupported)") || !strings.Contains(ta.out.String(), "--keys-file FILE") {
		t.Errorf("output %q", ta.out.String())
	}
}

func TestDisableNoWaitAndMissing(t *testing.T) {
	fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceInline))
	ta := newTestApp(fs, "")
	if err := ta.run("issuer", "disable", "ci", "--no-wait"); err != nil {
		t.Fatal(err)
	}
	if !specDisabled(fs.get("ci")) {
		t.Error("not disabled")
	}
	if err := ta.run("issuer", "disable", "nope"); exitCode(err) != exitNotFound {
		t.Errorf("a missing issuer: %v", err)
	}
}

// ---------------------------------------------------------------------------
// set-keys
// ---------------------------------------------------------------------------

func TestSetKeys(t *testing.T) {
	fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceInline))
	fs.controller = reportReady("")
	ta := newTestApp(fs, "")
	keys := testKeySet(t, "k2")
	if err := ta.run("issuer", "set-keys", "ci", "--keys-file", writeFile(t, keys)); err != nil {
		t.Fatal(err)
	}
	if got := str(fs.get("ci"), "spec", "oidc", "jwks", "inline"); got != keys {
		t.Errorf("inline keys not replaced")
	}
	if !strings.Contains(ta.out.String(), "Issuer ci publishes 1 key(s): k2") {
		t.Errorf("output %q", ta.out.String())
	}
}

func TestSetKeysRefusesKeysFromAURL(t *testing.T) {
	fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceDiscovery))
	ta := newTestApp(fs, "")
	err := ta.run("issuer", "set-keys", "ci", "--keys-file", writeFile(t, testKeySet(t, "k1")))
	if exitCode(err) != exitUsage || !strings.Contains(err.Error(), "takes its keys from a URL (Discovery)") {
		t.Errorf("got %v", err)
	}
	if ce, ok := err.(*cliError); !ok || !strings.Contains(ce.fix, "--switch-to-inline") {
		t.Errorf("the fix doesn't name --switch-to-inline: %v", err)
	}
	if got := source(fs.get("ci")); got != sourceDiscovery {
		t.Errorf("source %s after a refusal", got)
	}
	// set-keys has no --yes, so nothing but --switch-to-inline changes where the keys come from.
	err = ta.run("issuer", "set-keys", "ci", "--keys-file", writeFile(t, testKeySet(t, "k1")), "--yes")
	if exitCode(err) != exitUsage || source(fs.get("ci")) != sourceDiscovery {
		t.Errorf("with --yes: %v, source %s", err, source(fs.get("ci")))
	}
}

// TestSetKeysSwitchesToInlineInPlace: --switch-to-inline turns an issuer whose keys come from a URL into one with these
// pasted keys, keeping the object (its UID), its required claims and token lifetime, and warns that it stops
// following its own rotation.
func TestSetKeysSwitchesToInlineInPlace(t *testing.T) {
	for _, src := range []string{sourceDiscovery, sourceExplicitURL} {
		t.Run(src, func(t *testing.T) {
			u := newIssuer("ci", "https://ci.example.com", src)
			_ = unstructured.SetNestedField(u.Object, map[string]any{"repository_owner_id": "1234"}, "spec", "requiredClaims")
			_ = unstructured.SetNestedField(u.Object, "1h0m0s", "spec", "maxTokenLifetime")
			fs := newFakeServer(t, u)
			uid := fs.get("ci").GetUID()
			fs.controller = reportReady("")
			ta := newTestApp(fs, "")
			keys := testKeySet(t, "k2")
			if err := ta.run("issuer", "set-keys", "ci", "--keys-file", writeFile(t, keys), "--switch-to-inline"); err != nil {
				t.Fatal(err)
			}
			got := fs.get("ci")
			if source(got) != sourceInline || str(got, "spec", "oidc", "jwks", "inline") != keys {
				t.Errorf("not switched: source %s", source(got))
			}
			if _, found, _ := unstructured.NestedFieldNoCopy(got.Object, "spec", "oidc", "jwks", "explicitUrl"); found {
				t.Error("explicitUrl kept beside pasted keys")
			}
			if got.GetUID() != uid || str(got, "spec", "requiredClaims", "repository_owner_id") != "1234" ||
				str(got, "spec", "maxTokenLifetime") != "1h0m0s" || issuerURI(got) != "https://ci.example.com" {
				t.Errorf("the issuer wasn't kept as it was: %v", got.Object["spec"])
			}
			if !strings.Contains(ta.err.String(), "no longer follows its own key rotation") {
				t.Errorf("no warning: %q", ta.err.String())
			}
			if !strings.Contains(ta.out.String(), "Issuer ci now takes pasted keys, and publishes 1 key(s): k2") {
				t.Errorf("output %q", ta.out.String())
			}
		})
	}
}

// TestSetKeysWarnsOnlyAfterTheSwitchIsWritten: a switch that isn't written prints no warning that rotation stopped.
func TestSetKeysWarnsOnlyAfterTheSwitchIsWritten(t *testing.T) {
	u := newIssuer("ci", "https://ci.example.com", sourceDiscovery)
	now := metav1.Now()
	u.SetDeletionTimestamp(&now)
	fs := newFakeServer(t, u)
	ta := newTestApp(fs, "")
	err := ta.run("issuer", "set-keys", "ci", "--keys-file", writeFile(t, testKeySet(t, "k2")), "--switch-to-inline")
	if exitCode(err) != exitConflict || strings.Contains(ta.err.String(), "Warning") {
		t.Errorf("got %v, stderr %q", err, ta.err.String())
	}
	if source(fs.get("ci")) != sourceDiscovery {
		t.Error("switched an issuer being deleted")
	}
}

// TestSetKeysSwitchIsANoOpForPastedKeys: --switch-to-inline on an issuer that already has pasted keys only replaces
// them, with no warning, so a script that always passes it keeps working.
func TestSetKeysSwitchIsANoOpForPastedKeys(t *testing.T) {
	fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceInline))
	fs.controller = reportReady("")
	ta := newTestApp(fs, "")
	if err := ta.run("issuer", "set-keys", "ci", "--keys-file", writeFile(t, testKeySet(t, "k2")), "--switch-to-inline"); err != nil {
		t.Fatal(err)
	}
	if ta.err.String() != "" || !strings.Contains(ta.out.String(), "Issuer ci publishes 1 key(s): k2") {
		t.Errorf("stderr %q, output %q", ta.err.String(), ta.out.String())
	}
}

// ---------------------------------------------------------------------------
// delete
// ---------------------------------------------------------------------------

func TestDeleteConfirms(t *testing.T) {
	fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceDiscovery))
	ta := newTestApp(fs, "")
	if err := ta.run("issuer", "delete", "ci"); exitCode(err) != exitAborted {
		t.Fatalf("without a terminal or --yes: %v", err)
	}

	ta = newTestApp(fs, "wrong\n")
	ta.app.interactive = func() bool { return true }
	if err := ta.run("issuer", "delete", "ci"); exitCode(err) != exitAborted {
		t.Fatalf("a mistyped name: %v", err)
	}
	fs.get("ci") // still there

	ta = newTestApp(fs, "ci\n")
	ta.app.interactive = func() bool { return true }
	if err := ta.run("issuer", "delete", "ci"); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.client.Tracker().Get(issuerGVR, "", "ci"); err == nil {
		t.Error("still there after a confirmed delete")
	}
}

// TestDeleteEscapesTheAddressItConfirms: the issuer's address comes from the API, which accepts a bidirectional
// override in it, so the prompt prints it escaped, and the address being confirmed can't display reordered.
func TestDeleteEscapesTheAddressItConfirms(t *testing.T) {
	fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com/\u202emoc.elpmaxe", sourceDiscovery))
	ta := newTestApp(fs, "ci\n")
	ta.app.interactive = func() bool { return true }
	if err := ta.run("issuer", "delete", "ci"); err != nil {
		t.Fatal(err)
	}
	prompt := ta.err.String()
	if rawControl(prompt) || !strings.Contains(prompt, `https://ci.example.com/\u202emoc.elpmaxe`) {
		t.Errorf("the prompt printed the address raw, or not at all:\n%s", prompt)
	}
}

func TestDeleteYes(t *testing.T) {
	fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceDiscovery))
	ta := newTestApp(fs, "")
	if err := ta.run("issuer", "delete", "ci", "--yes"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ta.out.String(), "Issuer ci deleted from project acme-prod.") {
		t.Errorf("output %q", ta.out.String())
	}
}

// ---------------------------------------------------------------------------
// competing writes while waiting
// ---------------------------------------------------------------------------

// A write that another undoes before the controller reports, or an issuer deleted and recreated under the name, is
// reported as a conflict, never as the change taking effect.
func TestWaitsReportCompetingWrites(t *testing.T) {
	later := func(change func(u *unstructured.Unstructured)) func(u *unstructured.Unstructured) {
		return func(u *unstructured.Unstructured) {
			change(u)
			u.SetGeneration(u.GetGeneration() + 1)
			report(u, true, "KeySetVerified", "the key set is verified", str(u, "spec", "oidc", "jwks", "inline"))
		}
	}
	other := testKeySet(t, "other")
	cases := []struct {
		name       string
		controller func(u *unstructured.Unstructured)
		args       []string
		want       string
	}{
		{"disable, then re-enabled", later(func(u *unstructured.Unstructured) {
			unstructured.RemoveNestedField(u.Object, "spec", "disabled")
		}), []string{"issuer", "disable", "ci"}, "undid this one while waiting: it is enabled again"},
		{"set-keys, then other keys", later(func(u *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(u.Object, other, "spec", "oidc", "jwks", "inline")
		}), []string{"issuer", "set-keys", "ci", "--keys-file", writeFile(t, testKeySet(t, "k2"))},
			"its keys are no longer the ones sent"},
		{"disable, then deleted and recreated", func(u *unstructured.Unstructured) {
			u.SetUID("uid-recreated")
			u.SetGeneration(1)
			unstructured.RemoveNestedField(u.Object, "spec", "disabled")
			report(u, true, "KeySetVerified", "the key set is verified", "")
		}, []string{"issuer", "disable", "ci"}, "deleted and recreated while waiting"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceInline))
			fs.controller = tc.controller
			ta := newTestApp(fs, "")
			err := ta.run(tc.args...)
			if exitCode(err) != exitConflict || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want a conflict saying %q", err, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// set-keys writes only the issuer it read
// ---------------------------------------------------------------------------

// set-keys patches on condition of the resource version it read: an issuer recreated under the name, or rotated
// meanwhile, keeps its own keys; a status write meanwhile is retried.
func TestSetKeysWritesOnlyTheIssuerRead(t *testing.T) {
	const theirs = `{"keys":[{"kty":"EC","kid":"theirs","crv":"P-256","x":"a","y":"b"}]}`
	cases := []struct {
		name     string
		change   func(u *unstructured.Unstructured)
		wantCode int
		want     string
	}{
		{"recreated", func(u *unstructured.Unstructured) {
			u.SetUID("uid-recreated")
			_ = unstructured.SetNestedField(u.Object, theirs, "spec", "oidc", "jwks", "inline")
		}, exitConflict, "deleted and recreated since it was read"},
		{"rotated meanwhile", func(u *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(u.Object, theirs, "spec", "oidc", "jwks", "inline")
			u.SetGeneration(u.GetGeneration() + 1)
		}, exitConflict, "changed since it was read"},
		{"a status write meanwhile", func(u *unstructured.Unstructured) {
			report(u, true, "KeySetVerified", "the key set is verified", theirs)
		}, exitOK, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceInline))
			fs.controller = reportReady("")
			first := true
			fs.client.PrependReactor("get", "workloadidentityissuers", func(clienttesting.Action) (bool, runtime.Object, error) {
				if !first {
					return false, nil, nil
				}
				first = false
				read, err := fs.client.Tracker().Get(issuerGVR, "", "ci")
				if err != nil {
					return true, nil, err
				}
				changed := read.(*unstructured.Unstructured).DeepCopy()
				tc.change(changed)
				changed.SetResourceVersion(fs.nextRV())
				if err := fs.client.Tracker().Update(issuerGVR, changed, ""); err != nil {
					return true, nil, err
				}
				return true, read, nil // the command read the issuer as it was
			})
			keys := testKeySet(t, "k2")
			ta := newTestApp(fs, "")
			err := ta.run("issuer", "set-keys", "ci", "--keys-file", writeFile(t, keys))
			if exitCode(err) != tc.wantCode || (tc.want != "" && !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v, want exit %d saying %q", err, tc.wantCode, tc.want)
			}
			stored := str(fs.get("ci"), "spec", "oidc", "jwks", "inline")
			if tc.wantCode != exitOK && stored != theirs {
				t.Errorf("the newer issuer's keys were overwritten")
			}
			if tc.wantCode == exitOK && stored != keys {
				t.Errorf("the keys weren't written after the status write")
			}
		})
	}
}

// ---------------------------------------------------------------------------
// writes that carry keys never repeat the server's words
// ---------------------------------------------------------------------------

func TestAKeyWriteRefusalShowsNoServerText(t *testing.T) {
	const sentinel = "SENTINEL-FROM-THE-KEY-SET"
	gr := issuerGVR.GroupResource()
	refusals := map[string]struct {
		err      error
		wantCode int
		want     string
	}{
		"422": {apierrors.NewInvalid(schema.GroupKind{Group: "iam.miloapis.com", Kind: issuerKind}, "ci",
			field.ErrorList{field.Invalid(field.NewPath("spec", "oidc", "jwks", "inline"), sentinel, "refused: "+sentinel)}),
			exitInvalid, "spec.oidc.jwks.inline (FieldValueInvalid)"},
		"401": {apierrors.NewUnauthorized("refused: " + sentinel), exitForbidden, "not authenticated"},
		"403": {apierrors.NewForbidden(gr, "ci", errors.New("refused: "+sentinel)), exitForbidden, "not authorized"},
	}
	keys := writeFile(t, testKeySet(t, "k1"))
	for status, refusal := range refusals {
		for verb, args := range map[string][]string{
			"create":   {"issuer", "create", "ci", "--issuer-url", "https://ci.example.com", "--keys-file", keys},
			"set-keys": {"issuer", "set-keys", "ci", "--keys-file", keys},
		} {
			t.Run(status+" "+verb, func(t *testing.T) {
				fs, request := newFakeServer(t), "create"
				if verb == "set-keys" {
					fs, request = newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceInline)), "patch"
				}
				fs.client.PrependReactor(request, "workloadidentityissuers", func(clienttesting.Action) (bool, runtime.Object, error) {
					return true, nil, refusal.err
				})
				ta := newTestApp(fs, "")
				ce := toCLIError(ta.run(args...))
				if ce.code != refusal.wantCode || !strings.Contains(ce.msg, refusal.want) {
					t.Errorf("got %d %q", ce.code, ce.msg)
				}
				if strings.Contains(ce.msg+ce.fix+ta.err.String()+ta.out.String(), sentinel) {
					t.Errorf("the server's text reached the output: %q", ce.msg)
				}
			})
		}
	}
}

// An empty value, as from an unset script variable, never changes the key source asked for.
func TestEmptyKeyFlagsAreRefused(t *testing.T) {
	for name, args := range map[string][]string{
		"create --keys-file":   {"issuer", "create", "ci", "--issuer-url", "https://ci.example.com", "--keys-file", ""},
		"create --jwks-url":    {"issuer", "create", "ci", "--issuer-url", "https://ci.example.com", "--jwks-url", ""},
		"create --issuer-url":  {"issuer", "create", "ci", "--issuer-url", ""},
		"create --issuer-uri":  {"issuer", "create", "ci", "--issuer-uri", ""},
		"set-keys --keys-file": {"issuer", "set-keys", "ci", "--keys-file", ""},
	} {
		t.Run(name, func(t *testing.T) {
			fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceInline))
			ta := newTestApp(fs, "")
			if err := ta.run(args...); exitCode(err) != exitUsage || !strings.Contains(err.Error(), "is empty") {
				t.Errorf("got %v", err)
			}
			for _, a := range fs.client.Actions() {
				if a.GetVerb() != "get" {
					t.Errorf("sent a %s despite the empty flag", a.GetVerb())
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Ready means current
// ---------------------------------------------------------------------------

func TestReadyClaimsNeedCurrentStatus(t *testing.T) {
	t.Run("an edit after create, not yet reported on, isn't Ready", func(t *testing.T) {
		fs := newFakeServer(t)
		fs.controller = func(u *unstructured.Unstructured) {
			report(u, true, "KeySetVerified", "the key set is verified", str(u, "spec", "oidc", "jwks", "inline"))
			_ = unstructured.SetNestedField(u.Object, true, "spec", "disabled")
			u.SetGeneration(2) // a later edit the controller hasn't reported on
		}
		fs.client.PrependWatchReactor("workloadidentityissuers", func(clienttesting.Action) (bool, watch.Interface, error) {
			return true, watch.NewFake(), nil
		})
		ta := newTestApp(fs, "")
		err := ta.run("issuer", "create", "ci", "--issuer-url", "https://ci.example.com",
			"--keys-file", writeFile(t, testKeySet(t, "k1")), "--wait", "--timeout", "300ms")
		if exitCode(err) != exitTimeout {
			t.Errorf("got %v, want a timeout rather than Ready", err)
		}
	})
	t.Run("an issuer being deleted isn't Ready", func(t *testing.T) {
		fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceInline))
		fs.controller = func(u *unstructured.Unstructured) {
			reportReady("")(u)
			now := metav1.NewTime(testNow)
			u.SetDeletionTimestamp(&now)
		}
		ta := newTestApp(fs, "")
		err := ta.run("issuer", "set-keys", "ci", "--keys-file", writeFile(t, testKeySet(t, "k1")))
		if exitCode(err) != exitConflict || !strings.Contains(err.Error(), "being deleted") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a sent key left unpublished fails the rotation", func(t *testing.T) {
		fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceInline))
		fs.controller = func(u *unstructured.Unstructured) {
			report(u, true, "KeysDropped", "key k3 was dropped: too small", testKeySet(t, "k2"))
		}
		ta := newTestApp(fs, "")
		err := ta.run("issuer", "set-keys", "ci", "--keys-file", writeFile(t, testKeySet(t, "k2", "k3")))
		ce := toCLIError(err)
		if ce.code != exitNotReady || !strings.Contains(ce.msg, "key(s) k3 weren't published: key k3 was dropped") {
			t.Errorf("got %d %q", ce.code, ce.msg)
		}
	})
}

// A later edit during create --wait that swaps in another key under the same key ID is reported, not taken for the
// key created; and set-keys never writes to an issuer being deleted.
func TestCreateWaitAndSetKeysCheckWhatTheyWrite(t *testing.T) {
	t.Run("create --wait, then another key with the same kid", func(t *testing.T) {
		fs := newFakeServer(t)
		other := testKeySet(t, "k1")
		fs.controller = func(u *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(u.Object, other, "spec", "oidc", "jwks", "inline")
			u.SetGeneration(u.GetGeneration() + 1)
			report(u, true, "KeySetVerified", "the key set is verified", other)
		}
		ta := newTestApp(fs, "")
		err := ta.run("issuer", "create", "ci", "--issuer-url", "https://ci.example.com",
			"--keys-file", writeFile(t, testKeySet(t, "k1")), "--wait")
		if exitCode(err) != exitConflict || !strings.Contains(err.Error(), "key source is no longer the one created") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("set-keys on an issuer being deleted", func(t *testing.T) {
		deleting := newIssuer("ci", "https://ci.example.com", sourceInline)
		now := metav1.NewTime(testNow)
		deleting.SetDeletionTimestamp(&now)
		fs := newFakeServer(t, deleting)
		ta := newTestApp(fs, "")
		err := ta.run("issuer", "set-keys", "ci", "--keys-file", writeFile(t, testKeySet(t, "k2")))
		if exitCode(err) != exitConflict || !strings.Contains(err.Error(), "being deleted") {
			t.Errorf("got %v", err)
		}
		for _, a := range fs.client.Actions() {
			if a.GetVerb() == "patch" {
				t.Error("patched an issuer being deleted")
			}
		}
	})
}

// ---------------------------------------------------------------------------
// recovery and script output
// ---------------------------------------------------------------------------

// A watch whose starting point has expired (HTTP 410) is replaced by a fresh read, not reported as a failure.
func TestWaitRecoversFromAnExpiredWatch(t *testing.T) {
	fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceInline))
	opened := 0
	fs.client.PrependWatchReactor("workloadidentityissuers", func(clienttesting.Action) (bool, watch.Interface, error) {
		opened++
		reported := fs.get("ci").DeepCopy()
		report(reported, true, "KeySetVerified", "the key set is verified", "")
		if err := fs.client.Tracker().Update(issuerGVR, reported, ""); err != nil {
			return true, nil, err
		}
		return true, nil, apierrors.NewResourceExpired("too old resource version")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := waitFor(ctx, fs.client.Resource(issuerGVR), "ci", observedAtLeast(1))
	if err != nil || observedGeneration(got) != 1 || opened != 1 {
		t.Errorf("got %v, %v after %d watch(es)", got, err, opened)
	}
}

func TestDeleteRefusesObjectOutputBeforeWriting(t *testing.T) {
	fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceDiscovery))
	ta := newTestApp(fs, "")
	if err := ta.run("issuer", "delete", "ci", "--yes", "-o", "json"); exitCode(err) != exitUsage {
		t.Errorf("got %v", err)
	}
	fs.get("ci") // still there
}

// ---------------------------------------------------------------------------
// waitFor
// ---------------------------------------------------------------------------

func TestWaitForFollowsTheWatch(t *testing.T) {
	fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceInline))
	events := watch.NewFake()
	fs.client.PrependWatchReactor("workloadidentityissuers", func(clienttesting.Action) (bool, watch.Interface, error) {
		return true, events, nil
	})
	go func() {
		stale := newIssuer("ci", "https://ci.example.com", sourceInline)
		events.Modify(stale)
		events.Modify(withStatus(newIssuer("ci", "https://ci.example.com", sourceInline), "", "Ready=True/KeySetVerified"))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := waitFor(ctx, fs.client.Resource(issuerGVR), "ci", observedAtLeast(1))
	if err != nil || observedGeneration(got) != 1 {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestWaitForADeletedIssuer(t *testing.T) {
	fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceInline))
	events := watch.NewFake()
	fs.client.PrependWatchReactor("workloadidentityissuers", func(clienttesting.Action) (bool, watch.Interface, error) {
		return true, events, nil
	})
	go events.Delete(newIssuer("ci", "https://ci.example.com", sourceInline))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := waitFor(ctx, fs.client.Resource(issuerGVR), "ci", observedAtLeast(1)); !errors.Is(err, errDeleted) {
		t.Errorf("got %v", err)
	}
}

// equalJSON compares two values as JSON documents.
func equalJSON(a, b any) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ja) == string(jb)
}

var _ runtime.Object = (*unstructured.Unstructured)(nil)

// No next step deletes the issuer: the keys go into the issuer that exists, so whatever names it by UID keeps working.
func TestNoStepDeletesTheIssuer(t *testing.T) {
	for _, reason := range []string{"KeySourceNotSupported", "KeySetStale"} {
		u := withStatus(newIssuer("ci", "https://ci.example.com", sourceDiscovery), "", "Ready=False/"+reason)
		ta := newTestApp(newFakeServer(t, u), "")
		if err := ta.run("issuer", "show", "ci"); err != nil {
			t.Fatal(err)
		}
		if out := ta.out.String(); strings.Contains(out, "issuer delete") || strings.Contains(out, "issuer create") ||
			strings.Contains(out, "new UID") {
			t.Errorf("%s: the step re-creates the issuer:\n%s", reason, out)
		}
	}
}
