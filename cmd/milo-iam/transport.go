package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"strings"

	"go.datum.net/datumctl/plugin"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// issuerGVR names the workload identity issuer API. Issuers are cluster-scoped within a project's control plane.
var issuerGVR = schema.GroupVersionResource{Group: "iam.miloapis.com", Version: "v1alpha1", Resource: "workloadidentityissuers"}

// transportMode names how the plugin reaches the API.
type transportMode string

const (
	// modeDatum uses the context datumctl passes a plugin: a short-lived token from datumctl's credentials helper,
	// against the active project's control plane.
	modeDatum transportMode = "datum"
	// modeKubeconfig uses a kubeconfig named with --kubeconfig, for a control plane reached directly.
	modeKubeconfig transportMode = "kubeconfig"
)

// target is where a command's requests go.
type target struct {
	mode transportMode
	// project is the project whose control plane the requests reach. Every target has one: issuers belong to
	// projects.
	project string
	// kubeconfig is the --kubeconfig path, for suggested commands; empty through datumctl.
	kubeconfig string
	// session is datumctl's session (DATUM_SESSION), for suggested commands; empty with --kubeconfig. A session can
	// name another environment, so a suggested command without it could act on whichever session is active.
	session string
	config  *rest.Config
}

// again is what a suggested command adds to act on the same project, through the same connection: a command printed
// without it could act on another active project, or through another datumctl session, another environment.
// datumctl takes --session anywhere on a plugin's command line.
func (t *target) again() string {
	if t == nil {
		return ""
	}
	var s string
	if t.project != "" {
		s += " --project " + shellQuote(t.project)
	}
	if t.session != "" {
		s += " --session " + shellQuote(t.session)
	}
	if t.kubeconfig != "" {
		s += " --kubeconfig " + shellQuote(t.kubeconfig)
	}
	return s
}

// plainWord is what a shell takes as one word without quotes.
var plainWord = regexp.MustCompile(`^[A-Za-z0-9@%+=:,./_-]+$`)

// shellQuote keeps s one argument when pasted into a POSIX shell.
func shellQuote(s string) string {
	if plainWord.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// where describes the target for messages: "project acme-prod", or "this control plane".
func (t *target) where() string {
	if t == nil || t.project == "" {
		return "this control plane"
	}
	return "project " + t.project
}

// resolveTarget decides where requests go. The project is chosen one way everywhere: --project after the plugin
// name, else the project datumctl passes (its active project, which a leading `datumctl --project P` sets). Then:
//   - with --kubeconfig: the project's control plane on the kubeconfig's server. A server that already names a
//     project's control plane is used as is when it names the chosen project, refused when it names another, and
//     with no project chosen, it chooses its own; a server naming any other control plane is refused.
//   - otherwise, when datumctl runs the plugin: the project's control plane on datumctl's API host. With no project,
//     it fails rather than falling back to the organization's control plane.
//   - otherwise it fails, saying how to run it.
//
// With no project, every command fails before any request, reads included: an issuer written to Milo's own API or an
// organization's control plane would land outside every project. datumctl passes no project for an organization or
// platform-wide scope, or for a project name it refuses, so those fail here too.
//
// token is datumctl's credentials helper (plugin.Token), injected for tests.
func resolveTarget(kubeconfig, project string, pc plugin.PluginContext, token func() (string, error)) (*target, error) {
	chosenBy := "--project"
	if project == "" && pc.Project != "" {
		project, chosenBy = pc.Project, "datumctl's project"
	}
	if project != "" {
		if errs := validation.IsDNS1123Subdomain(project); len(errs) > 0 {
			return nil, usageErrorf("invalid project name %q: %s", project, strings.Join(errs, "; "))
		}
	}
	if kubeconfig != "" {
		// Under datumctl, the project comes from datumctl or --project, never from the kubeconfig alone: datumctl passes
		// no project for an organization or platform-wide scope, or for a project name it refuses, and a kubeconfig
		// naming another project must not stand in for the scope asked for.
		underDatumctl := pc.APIHost != "" || pc.CredentialsHelper != ""
		return kubeconfigTarget(kubeconfig, project, chosenBy, underDatumctl)
	}
	if pc.APIHost == "" || pc.CredentialsHelper == "" {
		return nil, usageErrorf("no Datum context and no kubeconfig").
			withFix("run it as `datumctl iam ...` after `datumctl login`, or pass --kubeconfig to reach a control plane directly.")
	}
	if project == "" {
		return nil, usageErrorf("no project selected; workload identity issuers belong to a project").
			withFix("choose one with `datumctl ctx use`, or pass --project.")
	}
	// The override applies to this context, and the URL comes from it: the SDK's package-level ControlPlaneURL reads
	// the environment again and would miss --project.
	pc.Project = project
	host, err := pc.ControlPlaneURL()
	if err != nil {
		return nil, newCLIError(exitUnavailable, err.Error()).withCause(err)
	}
	origin, err := url.Parse(host)
	if err != nil {
		return nil, newCLIError(exitUnavailable, fmt.Sprintf("datumctl's API host gives an invalid URL %q", host)).withCause(err)
	}
	// Fail now, with a clear fix, rather than inside the first request. The helper's own output isn't repeated.
	if t, err := token(); err != nil || t == "" {
		return nil, newCLIError(exitForbidden, "could not get an access token from datumctl").
			withFix("run `datumctl login`, then try again.").withCause(err)
	}
	cfg := &rest.Config{Host: host, UserAgent: userAgent()}
	cfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		return &bearerRoundTripper{next: rt, origin: origin, token: token}
	})
	return &target{mode: modeDatum, project: project, session: pc.Session, config: cfg}, nil
}

// projectPath matches a server URL path that ends in a project's control plane, as datumctl builds it:
// .../apis/resourcemanager.miloapis.com/v1alpha1/projects/P/control-plane.
var projectPath = regexp.MustCompile(`/apis/resourcemanager\.miloapis\.com/v1alpha1/projects/([^/]+)/control-plane/?$`)

// kubeconfigTarget loads the kubeconfig at path; with a project, chosen by chosenBy, it reaches that project's control
// plane on the kubeconfig's server. Only when the plugin runs on its own (not underDatumctl) may a kubeconfig whose
// server names a project's control plane choose that project.
func kubeconfigTarget(path, project, chosenBy string, underDatumctl bool) (*target, error) {
	rules := &clientcmd.ClientConfigLoadingRules{ExplicitPath: path}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil {
		return nil, usageErrorf("cannot use kubeconfig %s: %v", path, err).withCause(err)
	}
	cfg.UserAgent = userAgent()
	server, err := url.Parse(cfg.Host)
	if err != nil {
		return nil, usageErrorf("kubeconfig %s names an invalid server %q", path, cfg.Host)
	}
	namesControlPlane := strings.Contains(server.Path, "/control-plane")
	var named string
	if m := projectPath.FindStringSubmatch(server.Path); m != nil {
		named = m[1]
	}
	if named != "" {
		if errs := validation.IsDNS1123Subdomain(named); len(errs) > 0 {
			return nil, usageErrorf("kubeconfig %s names an invalid project %q: %s", path, named, strings.Join(errs, "; "))
		}
	}
	switch {
	case project == "" && named != "" && underDatumctl:
		return nil, usageErrorf("datumctl passed no project, as for an organization or platform-wide scope or a project "+
			"name it refused, and kubeconfig %s names project %s", path, named).
			withFix(fmt.Sprintf("pass --project %s after the plugin name to use that kubeconfig.", named))
	case project == "" && named != "":
		return &target{mode: modeKubeconfig, project: named, kubeconfig: path, config: cfg}, nil
	case project == "":
		// Only a project's control plane holds a project's issuers; Milo's own API and an organization's control
		// plane are outside every project.
		return nil, usageErrorf("no project selected, and kubeconfig %s reaches %s, which isn't a project's control plane", path, cfg.Host).
			withFix("pass --project, or choose a project with `datumctl ctx use`, or use a kubeconfig for a project's control plane.")
	case named == project:
		return &target{mode: modeKubeconfig, project: project, kubeconfig: path, config: cfg}, nil
	case named != "":
		return nil, usageErrorf("kubeconfig %s reaches project %s's control plane, but %s chose project %s", path, named, chosenBy, project).
			withFix(fmt.Sprintf("pass --project %s after the plugin name to use that kubeconfig, or use a kubeconfig for the API's root.", named))
	case namesControlPlane:
		return nil, usageErrorf("kubeconfig %s reaches a control plane other than a project's (%s), but %s chose project %s", path, cfg.Host, chosenBy, project).
			withFix("use a kubeconfig for the API's root, which reaches any project with --project.")
	}
	cfg.Host = projectControlPlane(cfg.Host, project)
	return &target{mode: modeKubeconfig, project: project, kubeconfig: path, config: cfg}, nil
}

// projectControlPlane is a project's control plane under an API server's root, as datumctl builds it.
func projectControlPlane(base, project string) string {
	return fmt.Sprintf("%s/apis/resourcemanager.miloapis.com/v1alpha1/projects/%s/control-plane",
		strings.TrimRight(base, "/"), project)
}

// bearerRoundTripper sets each request's Authorization header from datumctl's credentials helper, asked afresh for
// every request, as the SDK advises: the helper can return a token close to expiry, and a CLI makes few requests. It
// sends the token only to the API's own origin, and refuses redirects, so no credential follows one elsewhere.
type bearerRoundTripper struct {
	next   http.RoundTripper
	origin *url.URL
	token  func() (string, error)
}

func (b *bearerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != b.origin.Scheme || req.URL.Host != b.origin.Host {
		return nil, fmt.Errorf("refusing to send datumctl's credentials to %s://%s, which isn't the API's origin",
			req.URL.Scheme, req.URL.Host)
	}
	token, err := b.token()
	if err != nil || token == "" {
		// The helper's own output isn't repeated here; datumctl shows its own errors.
		return nil, errors.New("could not get an access token from datumctl; run `datumctl login`")
	}
	r := req.Clone(req.Context())
	r.Header.Set("Authorization", "Bearer "+token)
	resp, err := b.next.RoundTrip(r)
	if err == nil && resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != http.StatusNotModified &&
		resp.Header.Get("Location") != "" {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("the API answered with a redirect (HTTP %d); refusing to follow it", resp.StatusCode)
	}
	return resp, err
}

// userAgent names the plugin to the API as "datumctl-iam/<version> (<os>/<arch>)". Datum's activity log credits a
// change to the CLI only when the first product is "datumctl" or "datumctl-<plugin>", so the binary's own name
// (milo-iam) must not lead.
func userAgent() string {
	version := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '+', r == '_':
			return r
		}
		return -1
	}, pluginVersion)
	if version == "" {
		version = "dev"
	}
	return fmt.Sprintf("datumctl-%s/%s (%s/%s)", pluginName, version, runtime.GOOS, runtime.GOARCH)
}
