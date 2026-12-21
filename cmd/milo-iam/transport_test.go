package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"go.datum.net/datumctl/plugin"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
)

func writeKubeconfig(t *testing.T, server string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kubeconfig")
	content := `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: ` + server + `
contexts:
- name: c
  context:
    cluster: c
    user: u
current-context: c
users:
- name: u
  user:
    token: kubeconfig-token
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const testControlPlanes = "/apis/resourcemanager.miloapis.com/v1alpha1/projects/"

// The rules for where requests go, including the two ways a project is chosen under datumctl: datumctl's own
// leading --project reaches the plugin as its active project, and --project after the plugin name is the plugin's.
func TestResolveTarget(t *testing.T) {
	token := func() (string, error) { return "tok", nil }
	datum := plugin.PluginContext{APIHost: "api.example.test", CredentialsHelper: "/bin/datumctl", Org: "acme", Project: "active"}
	noProject := plugin.PluginContext{APIHost: "api.example.test", CredentialsHelper: "/bin/datumctl", Org: "acme"}
	root := writeKubeconfig(t, "https://milo.example.test:6443")
	scoped := writeKubeconfig(t, "https://milo.example.test"+testControlPlanes+"p/control-plane")
	organization := writeKubeconfig(t, "https://milo.example.test/apis/resourcemanager.miloapis.com/v1alpha1/organizations/acme/control-plane")
	contains := writeKubeconfig(t, "https://milo.example.test"+testControlPlanes+"p/control-plane/apis/x")
	slash := writeKubeconfig(t, "https://milo.example.test"+testControlPlanes+"p/control-plane/")

	cases := []struct {
		name        string
		kubeconfig  string
		project     string
		pc          plugin.PluginContext
		wantHost    string
		wantProject string
		wantMode    transportMode
		wantCode    int
	}{
		{name: "datumctl's active project, which a leading datumctl --project sets", pc: datum,
			wantHost: "https://api.example.test" + testControlPlanes + "active/control-plane", wantProject: "active", wantMode: modeDatum},
		{name: "--project after the plugin name wins", project: "other", pc: datum,
			wantHost: "https://api.example.test" + testControlPlanes + "other/control-plane", wantProject: "other", wantMode: modeDatum},
		{name: "no project fails, never the organization's control plane", pc: noProject, wantCode: exitUsage},
		{name: "--kubeconfig with datumctl's project (a leading datumctl --project) reaches it on the kubeconfig's server",
			kubeconfig: root, pc: datum,
			wantHost: "https://milo.example.test:6443" + testControlPlanes + "active/control-plane", wantProject: "active", wantMode: modeKubeconfig},
		{name: "--kubeconfig with --project reaches the project's control plane", kubeconfig: root, project: "p1", pc: datum,
			wantHost: "https://milo.example.test:6443" + testControlPlanes + "p1/control-plane", wantProject: "p1", wantMode: modeKubeconfig},
		{name: "--kubeconfig run directly with no project, to a server outside every project, fails", kubeconfig: root,
			wantCode: exitUsage},
		{name: "a server path that only contains a project's control plane isn't one", kubeconfig: contains,
			wantCode: exitUsage},
		{name: "a server path ending in a project's control plane and a slash is that project's", kubeconfig: slash,
			wantHost: "https://milo.example.test" + testControlPlanes + "p/control-plane/", wantProject: "p", wantMode: modeKubeconfig},
		{name: "a kubeconfig naming a project's control plane, with no project chosen, is that project's", kubeconfig: scoped,
			wantHost: "https://milo.example.test" + testControlPlanes + "p/control-plane", wantProject: "p", wantMode: modeKubeconfig},
		{name: "a kubeconfig naming the chosen project's control plane is used as is", kubeconfig: scoped, project: "p",
			wantHost: "https://milo.example.test" + testControlPlanes + "p/control-plane", wantProject: "p", wantMode: modeKubeconfig},
		{name: "a kubeconfig naming another project's control plane is refused (--project)", kubeconfig: scoped, project: "p2",
			wantCode: exitUsage},
		{name: "a kubeconfig naming another project's control plane is refused (datumctl's project)", kubeconfig: scoped, pc: datum,
			wantCode: exitUsage},
		{name: "under datumctl with no project (an organization scope), a kubeconfig's own project doesn't count",
			kubeconfig: scoped, pc: noProject, wantCode: exitUsage},
		{name: "under datumctl, --project chooses the kubeconfig's own project", kubeconfig: scoped, project: "p", pc: noProject,
			wantHost: "https://milo.example.test" + testControlPlanes + "p/control-plane", wantProject: "p", wantMode: modeKubeconfig},
		{name: "a kubeconfig naming an organization's control plane, with no project, fails", kubeconfig: organization,
			wantCode: exitUsage},
		{name: "a kubeconfig naming an organization's control plane, with a project, is refused", kubeconfig: organization,
			project: "p1", wantCode: exitUsage},
		{name: "neither datumctl nor a kubeconfig", wantCode: exitUsage},
		{name: "a project name that isn't a DNS name", project: "a/b", pc: datum, wantCode: exitUsage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveTarget(tc.kubeconfig, tc.project, tc.pc, token)
			if tc.wantCode != 0 {
				if code := exitCode(err); code != tc.wantCode {
					t.Fatalf("exit code %d (err %v), want %d", code, err, tc.wantCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveTarget: %v", err)
			}
			if got.config.Host != tc.wantHost || got.project != tc.wantProject || got.mode != tc.wantMode {
				t.Errorf("got host %q project %q mode %q, want %q %q %q",
					got.config.Host, got.project, got.mode, tc.wantHost, tc.wantProject, tc.wantMode)
			}
			if got.config.UserAgent != userAgent() {
				t.Errorf("User-Agent %q, want %q", got.config.UserAgent, userAgent())
			}
		})
	}
}

// The refusal says which project the kubeconfig reaches, what chose the other, and how to use the kubeconfig.
func TestKubeconfigForAnotherProjectSaysWhy(t *testing.T) {
	scoped := writeKubeconfig(t, "https://milo.example.test"+testControlPlanes+"p/control-plane")
	_, err := resolveTarget(scoped, "", plugin.PluginContext{Project: "active"}, nil)
	ce := toCLIError(err)
	if !strings.Contains(ce.msg, "reaches project p's control plane, but datumctl's project chose project active") ||
		!strings.Contains(ce.fix, "--project p") {
		t.Errorf("got %q, fix %q", ce.msg, ce.fix)
	}
}

// Suggested commands carry the same project and kubeconfig, quoted for a shell when needed.
func TestAgainQuotesForTheShell(t *testing.T) {
	tg := &target{project: "acme-prod", kubeconfig: "/home/me/my lab/it's.kubeconfig"}
	if got := tg.again(); got != " --project acme-prod --kubeconfig '/home/me/my lab/it'\\''s.kubeconfig'" {
		t.Errorf("again() = %q", got)
	}
	if got := (&target{project: "p", kubeconfig: "/plain/path.yaml"}).again(); got != " --project p --kubeconfig /plain/path.yaml" {
		t.Errorf("again() = %q", got)
	}
}

// Through datumctl, suggested commands carry its session, which can name another environment, so a pasted command
// acts where the command that printed it did. No session adds nothing, and --kubeconfig never carries one.
func TestAgainCarriesDatumctlSession(t *testing.T) {
	token := func() (string, error) { return "tok", nil }
	pc := plugin.PluginContext{APIHost: "api.example.test", CredentialsHelper: "/bin/datumctl", Project: "acme"}
	for session, want := range map[string]string{
		"staging":              " --project acme --session staging",
		"me@example.com's lab": ` --project acme --session 'me@example.com'\''s lab'`,
		"":                     " --project acme",
	} {
		pc.Session = session
		tg, err := resolveTarget("", "", pc, token)
		if err != nil {
			t.Fatal(err)
		}
		if got := tg.again(); got != want {
			t.Errorf("session %q: again() = %q, want %q", session, got, want)
		}
	}
	pc.Session = "staging"
	tg, err := resolveTarget(writeKubeconfig(t, "https://milo.example.test:6443"), "acme", pc, token)
	if err != nil {
		t.Fatal(err)
	}
	if got := tg.again(); strings.Contains(got, "--session") {
		t.Errorf("a kubeconfig target carries a session: %q", got)
	}
}

// The enable command a disabled issuer's next step prints names the session it was read through.
func TestShownEnableCommandKeepsTheSession(t *testing.T) {
	u := withStatus(newIssuer("ci", "https://ci.example.com", sourceInline), "", "Ready=False/Disabled")
	_ = unstructured.SetNestedField(u.Object, true, "spec", "disabled")
	fs := newFakeServer(t, u)
	ta := newTestApp(fs, "")
	ta.app.clientFactory = func() (dynamic.Interface, *target, error) {
		return fs.client, &target{mode: modeDatum, project: "acme-prod", session: "staging"}, nil
	}
	if err := ta.run("issuer", "show", "ci"); err != nil {
		t.Fatal(err)
	}
	if want := "datumctl iam issuer enable ci --project acme-prod --session staging"; !strings.Contains(ta.out.String(), want) {
		t.Errorf("output lacks %q:\n%s", want, ta.out.String())
	}
}

func TestNoProjectSaysHowToChooseOne(t *testing.T) {
	_, err := resolveTarget("", "", plugin.PluginContext{APIHost: "h", CredentialsHelper: "/x"}, nil)
	if ce := toCLIError(err); !strings.Contains(ce.fix, "datumctl ctx use") || !strings.Contains(ce.fix, "--project") {
		t.Errorf("fix %q should name `datumctl ctx use` and --project", ce.fix)
	}
}

// writeFakeHelper writes a stand-in for datumctl's credentials helper: `<helper> auth get-token` prints token.
func writeFakeHelper(t *testing.T, token string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake credentials helper is a POSIX shell script")
	}
	path := filepath.Join(t.TempDir(), "fake-datumctl")
	script := "#!/bin/sh\nif [ \"$1\" = auth ] && [ \"$2\" = get-token ]; then printf '%s' '" + token + "'; exit 0; fi\nexit 1\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// Under datumctl, a request goes to the chosen project's control plane with the helper's token and the plugin's
// User-Agent, all read through the SDK from the environment datumctl sets.
func TestDatumRequestsCarryTokenUserAgentAndProject(t *testing.T) {
	var gotPath, gotAuth, gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth, gotUA = r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"apiVersion":"iam.miloapis.com/v1alpha1","kind":"WorkloadIdentityIssuerList","metadata":{},"items":[]}`))
	}))
	defer srv.Close()
	t.Setenv("DATUM_API_HOST", srv.URL)
	t.Setenv("DATUM_CREDENTIALS_HELPER", writeFakeHelper(t, "sdk-token"))
	t.Setenv("DATUM_ORG", "acme")
	t.Setenv("DATUM_PROJECT", "active")
	t.Setenv("DATUM_SESSION", "")

	for _, tc := range []struct{ flag, want string }{{"", "active"}, {"other", "other"}} {
		a := newApp(IOStreams{}, &globalOptions{project: tc.flag, output: outputTable})
		ri, _, err := a.issuers()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ri.List(context.Background(), metav1.ListOptions{}); err != nil {
			t.Fatal(err)
		}
		wantPath := testControlPlanes + tc.want + "/control-plane/apis/iam.miloapis.com/v1alpha1/workloadidentityissuers"
		if gotPath != wantPath {
			t.Errorf("--project %q: path %q, want %q", tc.flag, gotPath, wantPath)
		}
		if gotAuth != "Bearer sdk-token" {
			t.Errorf("Authorization %q, want the helper's token", gotAuth)
		}
		if gotUA != userAgent() {
			t.Errorf("User-Agent %q, want %q", gotUA, userAgent())
		}
	}
}

// Each request asks datumctl's helper for a token afresh, as the SDK advises.
func TestEachRequestGetsAFreshToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	origin, _ := url.Parse(srv.URL)
	fetches := 0
	rt := &bearerRoundTripper{next: http.DefaultTransport, origin: origin, token: func() (string, error) {
		fetches++
		return "t", nil
	}}
	client := &http.Client{Transport: rt}
	for range 3 {
		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	if fetches != 3 {
		t.Errorf("fetched %d tokens for 3 requests", fetches)
	}
}

// A redirect is refused, so datumctl's token never follows it to another server.
func TestRedirectsAreRefusedAndCarryNoToken(t *testing.T) {
	var elsewhere int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere++
		if r.Header.Get("Authorization") != "" {
			t.Error("the other server received the token")
		}
	}))
	defer other.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer api.Close()
	t.Setenv("DATUM_API_HOST", api.URL)
	t.Setenv("DATUM_CREDENTIALS_HELPER", writeFakeHelper(t, "sdk-token"))
	t.Setenv("DATUM_PROJECT", "active")
	t.Setenv("DATUM_SESSION", "")
	a := newApp(IOStreams{}, &globalOptions{output: outputTable})
	ri, _, err := a.issuers()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ri.List(context.Background(), metav1.ListOptions{}); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("got %v, want the redirect refused", err)
	}
	if elsewhere != 0 {
		t.Errorf("the other server saw %d request(s)", elsewhere)
	}
	// A request built for another origin isn't sent with the token at all.
	origin, _ := url.Parse(api.URL)
	rt := &bearerRoundTripper{next: http.DefaultTransport, origin: origin, token: func() (string, error) { return "t", nil }}
	req, _ := http.NewRequest(http.MethodGet, other.URL, nil)
	if _, err := rt.RoundTrip(req); err == nil || elsewhere != 0 {
		t.Errorf("a request to another origin was sent (err %v)", err)
	}
}

func TestUserAgent(t *testing.T) {
	orig := pluginVersion
	t.Cleanup(func() { pluginVersion = orig })
	for version, want := range map[string]string{"0.1.0": "0.1.0", "0.1.0 (dirty)/x": "0.1.0dirtyx", "": "dev"} {
		pluginVersion = version
		if got := userAgent(); got != "datumctl-iam/"+want+" ("+runtime.GOOS+"/"+runtime.GOARCH+")" {
			t.Errorf("version %q: User-Agent %q", version, got)
		}
	}
}
