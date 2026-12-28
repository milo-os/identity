package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
)

const (
	issuerKind = "WorkloadIdentityIssuer"
	// defaultWait bounds how long a command waits for the controller to report on a change.
	defaultWait = 60 * time.Second
)

func newIssuerCommand(a *app) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "issuer",
		Aliases: []string{"issuers"},
		Short:   "Register and manage the token issuers a project trusts (WorkloadIdentityIssuer)",
		Long: `Register and manage the token issuers a project trusts.

An issuer is registered with its URL, exactly as its tokens' iss claim names it,
and with where its signing keys come from: its discovery document, a key set URL,
or public keys pasted in. Datum verifies the keys and publishes them in the
issuer's status, which is what every consumer of the issuer reads.`,
		// Refuse an unknown verb with a suggestion and exit 2, rather than printing help and exiting 0.
		RunE: func(c *cobra.Command, args []string) error {
			if len(args) == 0 {
				return c.Help()
			}
			return unknownSubcommandError(c, args[0])
		},
	}
	// cobra sets this only on the root during Execute; set it here so SuggestionsFor works for verbs.
	cmd.SuggestionsMinimumDistance = 2
	cmd.AddCommand(
		newIssuerCreateCommand(a),
		newIssuerListCommand(a),
		newIssuerShowCommand(a),
		newIssuerDisabledCommand(a, true),
		newIssuerDisabledCommand(a, false),
		newIssuerSetKeysCommand(a),
		newIssuerDeleteCommand(a),
	)
	return cmd
}

// ---------------------------------------------------------------------------
// issuer create
// ---------------------------------------------------------------------------

func newIssuerCreateCommand(a *app) *cobra.Command {
	var (
		uri         string
		uriAlias    string
		discovery   bool
		jwksURL     string
		keysFile    string
		claims      []string
		maxLifetime time.Duration
		dryRun      bool
		wait        bool
		timeout     time.Duration
		force       bool
	)
	cmd := &cobra.Command{
		Use:   "create NAME --issuer-url URL [--discovery | --jwks-url URL | --keys-file FILE]",
		Short: "Register an issuer",
		Long: `Register an issuer whose tokens the project's workloads present.

Where its signing keys come from, one of:
  --discovery        its discovery document names its key set (the default)
  --jwks-url URL     a key set URL, for an issuer without a discovery document
  --keys-file FILE   its public keys, pasted in: a JSON Web Key Set, "-" for
                     standard input. For an issuer Datum can't reach. Update them
                     as the issuer rotates its keys (issuer set-keys).

Keys from a URL are fetched where the control plane's key fetching is on. Where
it is off, an issuer with no fetched keys reports KeySourceNotSupported; one
with fetched keys keeps them until the controller's grace ends (Ready,
KeySetFetchFailed), then reports KeySetStale. Either way, paste its keys with
issuer set-keys --switch-to-inline, which keeps the issuer.

The command returns once the issuer is registered. --wait waits until the
controller reports on it, and fails unless the issuer is Ready.

It refuses an address another enabled issuer in the project already has:
consumers leave out both of two such issuers, so tokens from either stop
working. A disabled one is no rival, so an issuer can be replaced by disabling
it, creating the new one, then deleting the old. The check reads the project's
issuers first, so two commands at once can both pass it.`,
		Example: `  # A Kubernetes cluster's issuer, its public keys pasted in
  kubectl get --raw /openid/v1/jwks > cluster-keys.json
  datumctl iam issuer create build-cluster \
    --issuer-url https://oidc.build.example.com --keys-file cluster-keys.json --wait

  # A managed cluster's issuer, its keys fetched through its discovery document
  datumctl iam issuer create prod-cluster \
    --issuer-url https://oidc.eks.us-west-2.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE

  # Accept only tokens that carry a claim value
  datumctl iam issuer create ci --issuer-url https://ci.example.com \
    --required-claim repository_owner_id=1234`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if errs := validation.IsDNS1123Subdomain(name); len(errs) > 0 {
				return usageErrorf("invalid issuer name %q: %s", name, strings.Join(errs, "; "))
			}
			// An empty value, as from an unset script variable, must never change the key source asked for.
			for flag, value := range map[string]string{"issuer-url": uri, "issuer-uri": uriAlias, "jwks-url": jwksURL,
				"keys-file": keysFile} {
				if cmd.Flags().Changed(flag) && value == "" {
					return usageErrorf("--%s is empty", flag)
				}
			}
			// --issuer-uri, the API field's name, is still accepted for --issuer-url.
			switch url, alias := cmd.Flags().Changed("issuer-url"), cmd.Flags().Changed("issuer-uri"); {
			case url && alias && uri != uriAlias:
				return usageErrorf("--issuer-url and --issuer-uri name different addresses; give one")
			case alias:
				uri = uriAlias
			case !url:
				return usageErrorf("--issuer-url is required")
			}
			chosen := 0
			for _, set := range []bool{discovery, jwksURL != "", keysFile != ""} {
				if set {
					chosen++
				}
			}
			if chosen > 1 {
				return usageErrorf("choose one of --discovery, --jwks-url and --keys-file")
			}
			jwks := map[string]any{"source": sourceDiscovery}
			var sent []keyInfo
			switch {
			case jwksURL != "":
				jwks = map[string]any{"source": sourceExplicitURL, "explicitUrl": jwksURL}
			case keysFile != "":
				raw, keys, err := readKeySet(keysFile, a.io.In)
				if err != nil {
					return err
				}
				jwks, sent = map[string]any{"source": sourceInline, "inline": raw}, keys
			}
			spec := map[string]any{"oidc": map[string]any{"issuerUri": uri, "jwks": jwks}}
			required, err := parseClaims(claims)
			if err != nil {
				return err
			}
			if len(required) > 0 {
				spec["requiredClaims"] = required
			}
			if cmd.Flags().Changed("max-token-lifetime") {
				if maxLifetime <= 0 {
					return usageErrorf("--max-token-lifetime must be positive, got %s", maxLifetime)
				}
				spec["maxTokenLifetime"] = maxLifetime.String()
			}
			obj := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": iamGroupVersion,
				"kind":       issuerKind,
				"metadata":   map[string]any{"name": name},
				"spec":       spec,
			}}
			if dryRun {
				format := a.opts.output
				if format != outputJSON {
					format = outputYAML
				}
				if err := printObject(a.io.Out, format, obj.Object); err != nil {
					return err
				}
				_, err := fmt.Fprintln(a.io.ErrOut, "Dry run: nothing was sent, and no other issuer was checked for the same address.")
				return err
			}

			ri, t, err := a.issuers()
			if err != nil {
				return err
			}
			var disabledTwin string
			if !force {
				list, err := ri.List(cmd.Context(), metav1.ListOptions{})
				if err != nil {
					return twinCheckError(err, t)
				}
				if twin := twinIssuer(list.Items, name, uri, true); twin != "" {
					return twinError(twin, uri, t, "create")
				}
				disabledTwin = twinIssuer(list.Items, name, uri, false)
			}
			created, err := ri.Create(cmd.Context(), obj, metav1.CreateOptions{})
			switch {
			case apierrors.IsAlreadyExists(err):
				return newCLIError(exitConflict, fmt.Sprintf("an issuer named %q already exists in %s", name, t.where())).
					withFix("choose another name, or see the existing one with: datumctl iam issuer show " + name + t.again())
			case apierrors.IsNotFound(err):
				return notServedError(t, err)
			case err != nil && sent != nil:
				return keyWriteError(err, name, t)
			case err != nil:
				return classifyError(err)
			}
			if disabledTwin != "" {
				_, _ = fmt.Fprintf(a.io.ErrOut, "Note: issuer %s has the same address and is disabled. While both are enabled, neither "+
					"works: delete %s once this one replaces it.\n", printable(disabledTwin), printable(disabledTwin))
			}
			if !wait {
				return a.emit(created, func() error {
					_, err := fmt.Fprintf(a.io.Out, "Issuer %s registered in %s.\nFollow its status with: datumctl iam issuer show %s%s\n",
						name, t.where(), name, t.again())
					return err
				})
			}
			// A later edit can replace the key source during the wait, even with a key of the same ID, so the source
			// stored must still be the one created.
			sentSource, _, _ := unstructured.NestedMap(created.Object, "spec", "oidc", "jwks")
			took := func(u *unstructured.Unstructured) bool {
				now, _, _ := unstructured.NestedMap(u.Object, "spec", "oidc", "jwks")
				return equality.Semantic.DeepEqual(sentSource, now)
			}
			u, err := a.waitObserved(cmd.Context(), ri, created, timeout, took, "its key source is no longer the one created")
			if err != nil {
				return err
			}
			if !isReady(u) {
				return notReadyError(u, a.again(t))
			}
			if err := unpublishedError(u, sent, a.again(t)); err != nil {
				return err
			}
			return a.emit(u, func() error {
				keys := publishedKeys(str(u, "status", "keySet"))
				_, err := fmt.Fprintf(a.io.Out, "Issuer %s registered in %s and Ready, publishing %d key(s): %s\n",
					name, t.where(), len(keys), kids(keys))
				return err
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&uri, "issuer-url", "", "The issuer's URL, exactly as its tokens' iss claim names it (required)")
	f.StringVar(&uriAlias, "issuer-uri", "", "The same as --issuer-url")
	_ = f.MarkHidden("issuer-uri")
	f.BoolVar(&discovery, "discovery", false, "Fetch keys through the issuer's discovery document (the default)")
	f.StringVar(&jwksURL, "jwks-url", "", "Fetch keys from this key set URL")
	f.StringVar(&keysFile, "keys-file", "", `A JSON Web Key Set file holding the issuer's public keys ("-" for standard input)`)
	f.StringArrayVar(&claims, "required-claim", nil, "NAME=VALUE: accept only tokens whose claim NAME equals VALUE (repeatable)")
	f.DurationVar(&maxLifetime, "max-token-lifetime", 0, "Refuse tokens whose lifetime is longer than this")
	f.BoolVar(&dryRun, "dry-run", false, "Print the issuer as it would be sent, and send nothing")
	f.BoolVar(&wait, "wait", false, "Wait until the controller reports on the issuer, and fail unless it is Ready")
	f.DurationVar(&timeout, "timeout", defaultWait, "How long --wait waits")
	f.BoolVar(&force, "force", false, "Create it even when another enabled issuer has the same address; both then stop working")
	return cmd
}

// parseClaims turns NAME=VALUE flags into the API's requiredClaims.
func parseClaims(flags []string) (map[string]any, error) {
	out := map[string]any{}
	for _, f := range flags {
		name, value, ok := strings.Cut(f, "=")
		if !ok || name == "" {
			return nil, usageErrorf("invalid --required-claim %q: use NAME=VALUE", f)
		}
		if strings.ContainsAny(name, " \t") {
			return nil, usageErrorf("invalid --required-claim %q: the claim name has a space", f)
		}
		if _, dup := out[name]; dup {
			return nil, usageErrorf("--required-claim names %q twice", name)
		}
		out[name] = value
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// issuer list
// ---------------------------------------------------------------------------

func newIssuerListCommand(a *app) *cobra.Command {
	var watchFlag bool
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List the project's issuers",
		Long: `List the project's issuers and their state.

READY is True, Pending while the controller hasn't reported on the latest change,
or the reason the issuer isn't Ready. DOMAIN is True when the issuer's host is a
verified Domain of the project, or the reason it isn't; an issuer works without
one, and only features that require a verified domain read it. KEYS counts the
keys the issuer publishes.

--watch then prints one line each time an issuer's state changes, until
interrupted.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if watchFlag && a.opts.output != outputTable {
				return usageErrorf("--watch prints a line per change, so it takes the table output only")
			}
			ri, t, err := a.issuers()
			if err != nil {
				return err
			}
			list, err := ri.List(cmd.Context(), metav1.ListOptions{})
			switch {
			case apierrors.IsNotFound(err):
				return notServedError(t, err)
			case err != nil:
				return classifyError(err)
			}
			sort.Slice(list.Items, func(i, j int) bool { return list.Items[i].GetName() < list.Items[j].GetName() })
			if watchFlag {
				return a.watchIssuers(cmd.Context(), ri, list)
			}
			switch a.opts.output {
			case outputJSON, outputYAML:
				return printObject(a.io.Out, a.opts.output, list.UnstructuredContent())
			case outputName:
				for i := range list.Items {
					if _, err := fmt.Fprintf(a.io.Out, "workloadidentityissuer/%s\n", list.Items[i].GetName()); err != nil {
						return err
					}
				}
				return nil
			}
			if len(list.Items) == 0 {
				_, err := fmt.Fprintf(a.io.ErrOut, "No issuers in %s.\n", t.where())
				return err
			}
			now := a.now()
			tw := newTable(a.io.Out, "NAME", "ISSUER", "READY", "DOMAIN", "SOURCE", "KEYS", "LAST FETCH", "AGE")
			for i := range list.Items {
				u := &list.Items[i]
				cells := []string{u.GetName(), orDash(issuerURI(u)), readyCell(u), cell(u, condDomainVerified)}
				tw.row(append(cells, source(u), strconv.Itoa(len(publishedKeys(str(u, "status", "keySet")))),
					age(timeField(u, "status", "lastFetchTime"), now), age(u.GetCreationTimestamp().Time, now))...)
			}
			return tw.flush()
		},
	}
	cmd.Flags().BoolVarP(&watchFlag, "watch", "w", false, "After listing, print a line each time an issuer's state changes")
	return cmd
}

// watchLayout lays out --watch lines in fixed columns, since each line is printed as it happens: the time, then name,
// Ready, domain, source, last fetch, and the key IDs published.
type watchLayout struct{}

func (l watchLayout) render(cells ...string) string {
	widths := []int{20, 24, 18, 11, 10, 0}
	var b strings.Builder
	for i, c := range cells {
		if i > 0 {
			b.WriteByte(' ')
		}
		c = printable(c)
		if widths[i] > 0 {
			_, _ = fmt.Fprintf(&b, "%-*s", widths[i], c)
		} else {
			b.WriteString(c)
		}
	}
	return b.String()
}

func (l watchLayout) header() string {
	return l.render("NAME", "READY", "DOMAIN", "SOURCE", "LAST FETCH", "KIDS")
}

// line is an issuer's state on one --watch line, without the time.
func (l watchLayout) line(u *unstructured.Unstructured, deleted bool) string {
	ready := readyCell(u)
	if deleted {
		ready = "Deleted"
	}
	lastFetch := "-"
	if t := timeField(u, "status", "lastFetchTime"); !t.IsZero() {
		lastFetch = t.Local().Format("15:04:05")
	}
	return l.render(u.GetName(), ready, cell(u, condDomainVerified), source(u), lastFetch,
		orDash(kids(publishedKeys(str(u, "status", "keySet")))))
}

// watchIssuers prints the listed issuers, then a line whenever one's state changes, until ctx ends. A watch that ends
// or expires is replaced by a fresh list, whose changes are printed, and a new watch from it.
func (a *app) watchIssuers(ctx context.Context, ri dynamic.ResourceInterface, list *unstructured.UnstructuredList) error {
	layout := watchLayout{}
	if _, err := fmt.Fprintf(a.io.Out, "%-8s %s\n", "TIME", layout.header()); err != nil {
		return err
	}
	shown := map[string]string{}
	show := func(u *unstructured.Unstructured, deleted bool) {
		line := layout.line(u, deleted)
		if shown[u.GetName()] == line {
			return
		}
		if deleted {
			delete(shown, u.GetName())
		} else {
			shown[u.GetName()] = line
		}
		_, _ = fmt.Fprintf(a.io.Out, "%-8s %s\n", a.now().Local().Format("15:04:05"), line)
	}
	reconcile := func(list *unstructured.UnstructuredList) {
		present := map[string]bool{}
		for i := range list.Items {
			present[list.Items[i].GetName()] = true
			show(&list.Items[i], false)
		}
		for name := range shown {
			if !present[name] {
				gone := &unstructured.Unstructured{}
				gone.SetName(name)
				show(gone, true)
			}
		}
	}
	reconcile(list)
	rv := list.GetResourceVersion()
	for {
		w, err := ri.Watch(ctx, metav1.ListOptions{ResourceVersion: rv})
		switch {
		case err == nil:
			followAll(ctx, w, show)
			w.Stop()
		case ctx.Err() != nil:
			return nil
		case !expired(err):
			return classifyError(err)
		}
		if ctx.Err() != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(200 * time.Millisecond):
		}
		fresh, err := ri.List(ctx, metav1.ListOptions{})
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return classifyError(err)
		}
		sort.Slice(fresh.Items, func(i, j int) bool { return fresh.Items[i].GetName() < fresh.Items[j].GetName() })
		reconcile(fresh)
		rv = fresh.GetResourceVersion()
	}
}

// followAll prints each event of one watch until it ends, an error event arrives or ctx ends. The caller then lists
// again, so nothing that changed meanwhile goes unprinted.
func followAll(ctx context.Context, w watch.Interface, show func(*unstructured.Unstructured, bool)) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-w.ResultChan():
			if !ok {
				return
			}
			u, isIssuer := ev.Object.(*unstructured.Unstructured)
			switch {
			case ev.Type == watch.Error:
				return
			case !isIssuer:
			case ev.Type == watch.Added, ev.Type == watch.Modified:
				show(u, false)
			case ev.Type == watch.Deleted:
				show(u, true)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// issuer show
// ---------------------------------------------------------------------------

func newIssuerShowCommand(a *app) *cobra.Command {
	return &cobra.Command{
		Use:     "show NAME",
		Aliases: []string{"describe"},
		Short:   "Show an issuer's keys, conditions and what to do next",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ri, t, err := a.issuers()
			if err != nil {
				return err
			}
			u, err := ri.Get(cmd.Context(), args[0], metav1.GetOptions{})
			if err != nil {
				return getError(err, args[0], t)
			}
			return a.emit(u, func() error { return a.describe(u, t) })
		},
	}
}

// describe prints an issuer for a person: what it is, the keys it publishes (never their material), its conditions,
// and what to do next.
func (a *app) describe(u *unstructured.Unstructured, t *target) error {
	now := a.now()
	out := a.io.Out
	field := func(label, value string) {
		_, _ = fmt.Fprintf(out, "%-20s %s\n", label+":", printable(value))
	}
	field("Name", u.GetName())
	field("Issuer", orDash(issuerURI(u)))
	src := source(u)
	switch src {
	case sourceExplicitURL:
		field("Key source", src+" ("+str(u, "spec", "oidc", "jwks", "explicitUrl")+")")
	default:
		field("Key source", src)
	}
	if src != sourceInline {
		field("Key set URL", orDash(str(u, "status", "jwksUri")))
	}
	field("State", readyCell(u))
	if u.GetDeletionTimestamp() != nil {
		field("Deleting since", u.GetDeletionTimestamp().UTC().Format(time.RFC3339))
	}
	if behind(u) {
		field("Generation", fmt.Sprintf("%d (status describes %d: the controller hasn't reported on the latest change)",
			u.GetGeneration(), observedGeneration(u)))
	}
	claims, _, _ := unstructured.NestedStringMap(u.Object, "spec", "requiredClaims")
	if len(claims) > 0 {
		pairs := make([]string, 0, len(claims))
		for k, v := range claims {
			pairs = append(pairs, k+"="+v)
		}
		sort.Strings(pairs)
		field("Required claims", strings.Join(pairs, ", "))
	}
	if lifetime := str(u, "spec", "maxTokenLifetime"); lifetime != "" {
		field("Max token lifetime", lifetime)
	}
	keys := publishedKeys(str(u, "status", "keySet"))
	gen, _, _ := unstructured.NestedInt64(u.Object, "status", "keySetGeneration")
	field("Keys published", fmt.Sprintf("%d (key set generation %d)", len(keys), gen))
	if len(keys) > 0 {
		tw := newTable(out, "  KID", "TYPE", "ALG", "SIZE")
		for _, k := range keys {
			tw.row("  "+orDash(k.KID), orDash(k.Type), orDash(k.Alg), orDash(k.Size))
		}
		if err := tw.flush(); err != nil {
			return err
		}
	}
	if t := timeField(u, "status", "lastFetchTime"); !t.IsZero() {
		field("Last fetch", t.UTC().Format(time.RFC3339)+" ("+age(t, now)+" ago)")
	}
	if t := timeField(u, "status", "lastAttemptTime"); !t.IsZero() {
		field("Last attempt", t.UTC().Format(time.RFC3339)+" ("+age(t, now)+" ago)")
	}
	if conds := conditions(u); len(conds) > 0 {
		_, _ = fmt.Fprintln(out, "Conditions:")
		tw := newTable(out, "  TYPE", "STATUS", "REASON", "SINCE", "MESSAGE")
		for _, c := range conds {
			tw.row("  "+c.Type, c.Status, orDash(c.Reason), age(c.LastTransitionTime, now), orDash(c.Message))
		}
		if err := tw.flush(); err != nil {
			return err
		}
	}
	if step := nextStep(u, a.again(t)); step != "" {
		field("Next step", step)
	}
	return nil
}

// ---------------------------------------------------------------------------
// issuer disable, issuer enable
// ---------------------------------------------------------------------------

func newIssuerDisabledCommand(a *app, disable bool) *cobra.Command {
	var (
		noWait  bool
		timeout time.Duration
		force   bool
	)
	verb, short := "enable", "Enable a disabled issuer"
	if disable {
		verb, short = "disable", "Disable an issuer, so its tokens are refused"
	}
	cmd := &cobra.Command{
		Use:   verb + " NAME",
		Short: short,
		Long: short + `.

It waits until the controller reports on the change, unless --no-wait.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			ri, t, err := a.issuers()
			if err != nil {
				return err
			}
			var u *unstructured.Unstructured
			if disable {
				u, err = ri.Patch(cmd.Context(), name, types.MergePatchType, []byte(`{"spec":{"disabled":true}}`), metav1.PatchOptions{})
				if err != nil {
					err = getError(err, name, t)
				}
			} else {
				u, err = enableIssuer(cmd.Context(), ri, t, name, force)
			}
			if err != nil {
				return err
			}
			if !noWait {
				took := func(u *unstructured.Unstructured) bool { return specDisabled(u) == disable }
				undone := "it is enabled again"
				if !disable {
					undone = "it is disabled again"
				}
				if u, err = a.waitObserved(cmd.Context(), ri, u, timeout, took, undone); err != nil {
					return err
				}
			}
			return a.emit(u, func() error {
				var msg string
				switch {
				case noWait:
					msg = fmt.Sprintf("Issuer %s set to %sd; the controller reports on it shortly.", name, verb)
				case disable:
					msg = fmt.Sprintf("Issuer %s is disabled. Consumers refuse its tokens once they read the change.", name)
				case isReady(u):
					msg = fmt.Sprintf("Issuer %s is enabled and Ready.", name)
				default:
					msg = fmt.Sprintf("Issuer %s is enabled, but not Ready (%s).", name, printable(readyCell(u)))
					if step := nextStep(u, a.again(t)); step != "" {
						msg += "\nNext step: " + printable(step)
					}
				}
				_, err := fmt.Fprintln(a.io.Out, msg)
				return err
			})
		},
	}
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once the change is written")
	cmd.Flags().DurationVar(&timeout, "timeout", defaultWait, "How long to wait for the controller")
	if !disable {
		cmd.Long += `

It refuses while another enabled issuer in the project has the same address:
consumers leave out both of two such issuers, so tokens from either stop
working. The check reads the project's issuers first, so it can race.

It enables only the issuer it read: if the issuer is edited or recreated
meanwhile, it changes nothing.`
		cmd.Flags().BoolVar(&force, "force", false, "Enable it even when another enabled issuer has the same address; both then stop working")
	}
	return cmd
}

// enableIssuer enables the issuer called name, exactly as it was first read: the patch carries the resourceVersion read,
// and after a conflict it reads again and goes on only if the issuer is still the same one with the same spec, as after
// a status write. So a spec edited since, or an issuer created under the name since, is never enabled unseen. It refuses
// an address another enabled issuer has, unless force.
func enableIssuer(ctx context.Context, ri dynamic.ResourceInterface, t *target, name string, force bool) (*unstructured.Unstructured, error) {
	const nothing = "nothing was enabled"
	show := "datumctl iam issuer show " + name + t.again()
	var first *unstructured.Unstructured
	for attempt := 1; ; attempt++ {
		seen, err := readToEnable(ctx, ri, t, name, force)
		if err != nil {
			return nil, err
		}
		if first == nil {
			first = seen
		}
		switch {
		case seen.GetUID() != first.GetUID():
			return nil, newCLIError(exitConflict, fmt.Sprintf("issuer %s was deleted and recreated while it was being enabled; %s", name, nothing)).
				withFix("see the new one with: " + show + ", then enable it if it's the one meant.")
		case seen.GetGeneration() != first.GetGeneration():
			return nil, newCLIError(exitConflict, fmt.Sprintf("issuer %s changed while it was being enabled (generation %d, now %d); %s",
				name, first.GetGeneration(), seen.GetGeneration(), nothing)).
				withFix("check the change with: " + show + ", then enable it if it's still right.")
		case seen.GetResourceVersion() == "":
			return nil, newCLIError(exitError, fmt.Sprintf("the API returned issuer %s without a resource version, so it can't be "+
				"enabled safely; %s", name, nothing))
		}
		body := fmt.Sprintf(`{"metadata":{"resourceVersion":%q},"spec":{"disabled":null}}`, seen.GetResourceVersion())
		u, err := ri.Patch(ctx, name, types.MergePatchType, []byte(body), metav1.PatchOptions{})
		switch {
		case err == nil:
			return u, nil
		case !apierrors.IsConflict(err):
			return nil, getError(err, name, t)
		case attempt >= 3:
			return nil, newCLIError(exitConflict, fmt.Sprintf("issuer %s kept changing while it was being enabled; %s", name, nothing)).
				withFix("try again: datumctl iam issuer enable " + name + t.again())
		}
	}
}

// readToEnable reads the issuer called name, and refuses it when another enabled issuer has its address. With force it
// reads only that issuer, so it needs no right to list the others.
func readToEnable(ctx context.Context, ri dynamic.ResourceInterface, t *target, name string, force bool) (*unstructured.Unstructured, error) {
	if force {
		u, err := ri.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, getError(err, name, t)
		}
		return u, nil
	}
	list, err := ri.List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, twinCheckError(err, t)
	}
	for i := range list.Items {
		u := &list.Items[i]
		if u.GetName() != name {
			continue
		}
		if uri := issuerURI(u); uri != "" {
			if twin := twinIssuer(list.Items, name, uri, true); twin != "" {
				return nil, twinError(twin, uri, t, "enable")
			}
		}
		return u, nil
	}
	return nil, newCLIError(exitNotFound, fmt.Sprintf("no issuer %q in %s", name, t.where())).
		withFix("list the project's issuers with: datumctl iam issuer list" + t.again())
}

// twinIssuer names another issuer in items with the address uri, compared exactly, as consumers compare it, and not
// being deleted: an enabled one when enabled is true, else a disabled one; "" if there is none. Consumers leave out
// both of two enabled issuers with one address, so tokens from either stop working; a disabled one is no rival.
func twinIssuer(items []unstructured.Unstructured, name, uri string, enabled bool) string {
	for i := range items {
		u := &items[i]
		if u.GetName() == name || u.GetDeletionTimestamp() != nil || issuerURI(u) != uri {
			continue
		}
		if specDisabled(u) != enabled {
			return u.GetName()
		}
	}
	return ""
}

// twinError refuses to verb an issuer whose address the enabled issuer twin already has.
func twinError(twin, uri string, t *target, verb string) *cliError {
	return newCLIError(exitConflict, fmt.Sprintf("issuer %s in %s already has the address %s and is enabled; "+
		"consumers leave out both of two enabled issuers with one address", twin, t.where(), uri)).
		withFix(fmt.Sprintf("to replace it, disable it first (datumctl iam issuer disable %s%s), %s this one, then delete it; "+
			"--force %ss it anyway, and then neither works.", twin, t.again(), verb, verb))
}

// twinCheckError reports that the issuers couldn't be read to look for one with the same address.
func twinCheckError(err error, t *target) *cliError {
	if apierrors.IsNotFound(err) {
		return notServedError(t, err)
	}
	ce := classifyError(err)
	out := newCLIError(ce.code, "cannot read the project's issuers to check that no other enabled issuer has this address: "+ce.msg).
		withFix(ce.fix).withCause(err)
	if apierrors.IsForbidden(err) {
		out.fix = "ask for a role that can list the project's issuers, or pass --force to skip the check."
	}
	return out
}

// ---------------------------------------------------------------------------
// issuer set-keys
// ---------------------------------------------------------------------------

func newIssuerSetKeysCommand(a *app) *cobra.Command {
	var (
		keysFile       string
		noWait         bool
		timeout        time.Duration
		switchToInline bool
	)
	cmd := &cobra.Command{
		Use:   "set-keys NAME --keys-file FILE",
		Short: "Replace an issuer's pasted public keys, as when it rotates them",
		Long: `Replace an issuer's pasted public keys, as when it rotates them.

Publish a new key before the issuer signs with it: send a key set holding both
the old and the new key, and remove the old key once no live token needs it.

An issuer whose keys come from a URL follows its own rotation, and this command
refuses it unless --switch-to-inline. That switches it to the pasted keys in
place, keeping its UID, required claims and token lifetime, and it then stops
following its own rotation. Paste every key the issuer signs with now: a token
signed by a key left out is refused. It is for a control plane that doesn't
fetch keys from a URL. No issuer command switches it back to its URL; an edit
of its spec.oidc.jwks through the API does.

It waits until the controller reports on the new keys, and fails unless the
issuer is Ready, unless --no-wait.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if keysFile == "" {
				return usageErrorf("--keys-file is empty: name a JSON Web Key Set file, or - for standard input")
			}
			ri, t, err := a.issuers()
			if err != nil {
				return err
			}
			current, err := ri.Get(cmd.Context(), name, metav1.GetOptions{})
			if err != nil {
				return getError(err, name, t)
			}
			src := source(current)
			switching := src != sourceInline
			if switching && !switchToInline {
				return usageErrorf("issuer %s takes its keys from a URL (%s); set-keys replaces pasted keys", name, src).
					withFix("where the control plane fetches keys, they follow the issuer's own rotation. To paste its keys " +
						"instead, keeping the issuer, add --switch-to-inline; it then stops following its own rotation.")
			}
			raw, sent, err := readKeySet(keysFile, a.io.In)
			if err != nil {
				return err
			}
			u, err := patchKeys(cmd.Context(), ri, t, current, raw, switching)
			if err != nil {
				return err
			}
			if switching {
				_, _ = fmt.Fprintf(a.io.ErrOut, "Warning: issuer %s no longer follows its own key rotation: it accepts "+
					"only the keys pasted, until you replace them with set-keys.\n", name)
			}
			if noWait {
				return a.emit(u, func() error {
					_, err := fmt.Fprintf(a.io.Out, "Keys sent for issuer %s (%d in the file: %s); the controller verifies them shortly.\n",
						name, len(sent), kids(sent))
					return err
				})
			}
			took := func(u *unstructured.Unstructured) bool {
				return source(u) == sourceInline && str(u, "spec", "oidc", "jwks", "inline") == raw
			}
			if u, err = a.waitObserved(cmd.Context(), ri, u, timeout, took, "its keys are no longer the ones sent"); err != nil {
				return err
			}
			if !isReady(u) {
				return notReadyError(u, a.again(t))
			}
			if err := unpublishedError(u, sent, a.again(t)); err != nil {
				return err
			}
			return a.emit(u, func() error {
				keys := publishedKeys(str(u, "status", "keySet"))
				now := ""
				if switching {
					now = " now takes pasted keys, and"
				}
				_, err := fmt.Fprintf(a.io.Out, "Issuer %s%s publishes %d key(s): %s\n", name, now, len(keys), kids(keys))
				return err
			})
		},
	}
	cmd.Flags().StringVar(&keysFile, "keys-file", "", `A JSON Web Key Set file holding the issuer's public keys ("-" for standard input) (required)`)
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once the keys are written")
	cmd.Flags().DurationVar(&timeout, "timeout", defaultWait, "How long to wait for the controller")
	cmd.Flags().BoolVar(&switchToInline, "switch-to-inline", false,
		"Switch an issuer whose keys come from a URL to these pasted keys, keeping it; it stops following its own rotation")
	_ = cmd.MarkFlagRequired("keys-file")
	return cmd
}

// ---------------------------------------------------------------------------
// issuer delete
// ---------------------------------------------------------------------------

func newIssuerDeleteCommand(a *app) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:     "delete NAME",
		Aliases: []string{"rm"},
		Short:   "Delete an issuer",
		Long: `Delete an issuer. Workloads presenting its tokens lose access once consumers
read the change.

It asks you to type the issuer's name, unless --yes. Without a terminal to ask
on, it refuses unless --yes.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if a.opts.output == outputJSON || a.opts.output == outputYAML {
				return usageErrorf("delete prints no object; use the table output or -o name")
			}
			ri, t, err := a.issuers()
			if err != nil {
				return err
			}
			current, err := ri.Get(cmd.Context(), name, metav1.GetOptions{})
			if err != nil {
				return getError(err, name, t)
			}
			prompt := fmt.Sprintf("Deleting issuer %s (%s) in %s. Workloads presenting its tokens lose access once "+
				"consumers read the change.", name, printable(orDash(issuerURI(current))), t.where())
			if err := a.confirmTyped(name, prompt, yes); err != nil {
				return err
			}
			// Delete exactly the issuer confirmed, not one recreated under its name meanwhile.
			uid := current.GetUID()
			err = ri.Delete(cmd.Context(), name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}})
			if err != nil {
				return getError(err, name, t)
			}
			if a.opts.output == outputName {
				_, err := fmt.Fprintf(a.io.Out, "workloadidentityissuer/%s\n", name)
				return err
			}
			_, err = fmt.Fprintf(a.io.Out, "Issuer %s deleted from %s.\n", name, t.where())
			return err
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "Delete without asking for the name")
	return cmd
}

// ---------------------------------------------------------------------------
// shared
// ---------------------------------------------------------------------------

// isReady reports whether status says the issuer, as it stands now, is Ready: not being deleted, status observed at
// the current generation, and the Ready condition True and no older than that.
func isReady(u *unstructured.Unstructured) bool {
	c := findCondition(u, condReady)
	return c != nil && c.Status == "True" && u.GetDeletionTimestamp() == nil && !behind(u) &&
		(c.ObservedGeneration == 0 || c.ObservedGeneration >= u.GetGeneration())
}

// unpublishedError fails a command whose keys were sent when the controller published fewer of them, as when it drops
// a key it can't use: a key not in status isn't published to consumers at all. The change stands.
func unpublishedError(u *unstructured.Unstructured, sent []keyInfo, again string) *cliError {
	if len(sent) == 0 {
		return nil
	}
	published := publishedKeys(str(u, "status", "keySet"))
	have := map[string]bool{}
	for _, k := range published {
		have[k.KID] = true
	}
	var missing []string
	for _, k := range sent {
		if k.KID != "" && !have[k.KID] {
			missing = append(missing, k.KID)
		}
	}
	short := len(published) < len(sent)
	if len(missing) == 0 && !short {
		return nil
	}
	what := fmt.Sprintf("%d of the %d keys sent", len(sent)-len(published), len(sent))
	if len(missing) > 0 {
		what = "key(s) " + printable(strings.Join(missing, ","))
	}
	msg := fmt.Sprintf("issuer %s is Ready, but %s weren't published", u.GetName(), what)
	if c := findCondition(u, condReady); c != nil && c.Message != "" {
		msg += ": " + printable(c.Message)
	}
	return newCLIError(exitNotReady, msg).
		withFix("the keys sent are stored; don't sign with a key that isn't published. See: datumctl iam issuer show " + u.GetName() + again)
}

// patchKeys replaces current's pasted key set on condition that the issuer is still the one read (by its resource
// version), so keys never land on an issuer recreated under the name, or over a rotation made since the read. A
// conflict from a status write alone (the same issuer at the same generation) is retried from a fresh read.
func patchKeys(ctx context.Context, ri dynamic.ResourceInterface, t *target, current *unstructured.Unstructured,
	raw string, switching bool) (*unstructured.Unstructured, error) {
	name := current.GetName()
	for attempt := 0; ; attempt++ {
		// Write only on a precondition, and never to an issuer on its way out.
		switch {
		case current.GetDeletionTimestamp() != nil:
			return nil, newCLIError(exitConflict, fmt.Sprintf("issuer %s is being deleted; its keys were left as they are", name))
		case current.GetResourceVersion() == "":
			return nil, newCLIError(exitError, fmt.Sprintf("the API returned issuer %s without a resource version, so its "+
				"keys can't be replaced safely; nothing was written", name))
		}
		jwks := map[string]any{"inline": raw}
		if switching {
			// The API takes inline only with source Inline, and refuses explicitUrl beside it.
			jwks["source"], jwks["explicitUrl"] = sourceInline, nil
		}
		patch := map[string]any{"spec": map[string]any{"oidc": map[string]any{"jwks": jwks}}}
		patch["metadata"] = map[string]any{"resourceVersion": current.GetResourceVersion()}
		body, err := json.Marshal(patch)
		if err != nil {
			return nil, err
		}
		u, err := ri.Patch(ctx, name, types.MergePatchType, body, metav1.PatchOptions{})
		if err == nil {
			return u, nil
		}
		if !apierrors.IsConflict(err) {
			return nil, keyWriteError(err, name, t)
		}
		fresh, gerr := ri.Get(ctx, name, metav1.GetOptions{})
		unchanged := "its keys were left as they are"
		switch {
		case apierrors.IsNotFound(gerr):
			return nil, newCLIError(exitConflict, fmt.Sprintf("issuer %s was deleted since it was read; %s", name, unchanged))
		case gerr != nil:
			return nil, classifyError(gerr)
		case fresh.GetUID() != current.GetUID():
			return nil, newCLIError(exitConflict, fmt.Sprintf("issuer %s was deleted and recreated since it was read; %s",
				name, unchanged)).withFix("check it with: datumctl iam issuer show " + name + t.again() + ", then run set-keys again if it is the one meant")
		case fresh.GetGeneration() != current.GetGeneration():
			return nil, newCLIError(exitConflict, fmt.Sprintf("issuer %s changed since it was read (generation %d, now %d); %s",
				name, current.GetGeneration(), fresh.GetGeneration(), unchanged)).
				withFix("check it with: datumctl iam issuer show " + name + t.again() + ", then run set-keys again")
		case attempt >= 2:
			return nil, newCLIError(exitConflict, fmt.Sprintf("issuer %s kept changing; %s", name, unchanged))
		}
		current = fresh
	}
}

// keyWriteError explains an error from a write that carried a key set without the server's own words, which can
// repeat the value refused: here, the keys. It keeps the status code, the reason and each cause's field and type.
func keyWriteError(err error, name string, t *target) *cliError {
	var se *apierrors.StatusError
	if !errors.As(err, &se) {
		return classifyError(err)
	}
	st := se.ErrStatus
	switch st.Code {
	case 401:
		return newCLIError(exitForbidden, "not authenticated; the server's message isn't shown, since it can repeat the keys sent").
			withFix("run `datumctl login`, or check the credentials in your kubeconfig.").withCause(err)
	case 403:
		return newCLIError(exitForbidden, "not authorized; the server's message isn't shown, since it can repeat the keys sent").
			withFix("check the project, and that your role in it covers workload identity issuers. A service that uses the " +
				"project's issuers can also ask for a permission of its own; an owner of the project can tell you.").withCause(err)
	case 404:
		return getError(err, name, t)
	}
	msg := fmt.Sprintf("the API refused the issuer (HTTP %d, %s)", st.Code, st.Reason)
	if st.Details != nil && len(st.Details.Causes) > 0 {
		causes := make([]string, 0, len(st.Details.Causes))
		for _, c := range st.Details.Causes {
			field := c.Field
			if field == "" {
				field = "the object"
			}
			causes = append(causes, fmt.Sprintf("%s (%s)", field, c.Type))
		}
		msg += ": " + strings.Join(causes, ", ")
	}
	code := exitError
	switch st.Code {
	case 400, 422:
		code = exitInvalid
	case 409:
		code = exitConflict
	}
	return newCLIError(code, msg).withFix("the server's message isn't shown, since it can repeat the keys sent. Check " +
		"the key set; issuer create --dry-run prints the object without sending it.").withCause(err)
}

// emit prints an issuer in the chosen output format, or calls human for the table format.
func (a *app) emit(u *unstructured.Unstructured, human func() error) error {
	return a.emitAs(kindIssuer, u, human)
}

// emitAs prints u, of kind k, in the chosen output format, or calls human for the table format.
func (a *app) emitAs(k kind, u *unstructured.Unstructured, human func() error) error {
	switch a.opts.output {
	case outputJSON, outputYAML:
		return printObject(a.io.Out, a.opts.output, u.Object)
	case outputName:
		_, err := fmt.Fprintf(a.io.Out, "%s/%s\n", k.resource, u.GetName())
		return err
	}
	return human()
}

// waitObserved is waitObservedAs for an issuer.
func (a *app) waitObserved(ctx context.Context, ri dynamic.ResourceInterface, written *unstructured.Unstructured,
	timeout time.Duration, took func(*unstructured.Unstructured) bool, undone string) (*unstructured.Unstructured, error) {
	return a.waitObservedAs(kindIssuer, ctx, ri, written, timeout, took, undone)
}

// waitObservedAs waits until the controller has reported on written's generation, for that same object (by UID): an
// object recreated under its name meanwhile is reported as a replacement, never as the outcome. took, when set,
// checks that the change written still stands once reported on; a later write that undid it is reported as a
// conflict, undone saying what it undid. A timeout says the change was written, and what status still describes.
func (a *app) waitObservedAs(k kind, ctx context.Context, ri dynamic.ResourceInterface, written *unstructured.Unstructured,
	timeout time.Duration, took func(*unstructured.Unstructured) bool, undone string) (*unstructured.Unstructured, error) {
	name, gen, uid := written.GetName(), written.GetGeneration(), written.GetUID()
	show := "datumctl iam " + k.command + " show " + name + a.again(a.cachedTarget)
	wctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// Done once status describes the change written and the object's current spec, so what follows judges the object
	// as it is; or when it was replaced or is being deleted.
	got, err := waitFor(wctx, ri, name, func(u *unstructured.Unstructured) bool {
		return u.GetUID() != uid || u.GetDeletionTimestamp() != nil ||
			(observedGeneration(u) >= gen && observedGeneration(u) >= u.GetGeneration())
	})
	switch {
	case err == nil && got.GetUID() != uid:
		return got, newCLIError(exitConflict, fmt.Sprintf("%s %s was deleted and recreated while waiting; the change "+
			"was made to the %s that was deleted", k.noun, name, k.noun)).
			withFix("see the new one with: " + show)
	case err == nil && got.GetDeletionTimestamp() != nil:
		return got, newCLIError(exitConflict, fmt.Sprintf("%s %s is being deleted", k.noun, name))
	case err == nil && took != nil && !took(got):
		return got, newCLIError(exitConflict, fmt.Sprintf("a later change to %s %s undid this one while waiting: %s "+
			"(this change was generation %d; it is now at %d)", k.noun, name, undone, gen, got.GetGeneration())).
			withFix("see its current state with: " + show)
	case err == nil:
		return got, nil
	case errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
		var seen int64
		if got != nil {
			seen = observedGeneration(got)
		}
		return got, newCLIError(exitTimeout, fmt.Sprintf("the change to %s %s was written (generation %d), but after %s "+
			"its status still describes generation %d", k.noun, name, gen, timeout, seen)).
			withFix("check later with: " + show + ". If its status never catches up, the control plane may not run the " +
				"controller for " + k.plural + ".")
	case ctx.Err() != nil:
		return got, newCLIError(exitError, fmt.Sprintf("stopped waiting for %s %s; the change was written", k.noun, name))
	case errors.Is(err, errDeleted):
		return got, newCLIError(exitNotFound, fmt.Sprintf("%s %s was deleted while waiting", k.noun, name))
	}
	ce := classifyError(err)
	return got, newCLIError(ce.code, fmt.Sprintf("the change to %s %s was written, but following it failed: %s", k.noun, name, ce.msg)).
		withFix(ce.fix).withCause(err)
}

// notReadyError says why an issuer isn't Ready, and what to do; again ends the suggested commands.
func notReadyError(u *unstructured.Unstructured, again string) *cliError {
	msg := fmt.Sprintf("issuer %s isn't Ready", u.GetName())
	if c := findCondition(u, condReady); c != nil {
		msg += fmt.Sprintf(": %s: %s", printable(c.Reason), printable(c.Message))
	}
	return newCLIError(exitNotReady, msg).withFix(nextStep(u, again))
}

// getError is getErrorAs for an issuer.
func getError(err error, name string, t *target) *cliError {
	return getErrorAs(kindIssuer, err, name, t)
}

// getErrorAs explains an error from a request about one named object of kind k: a missing object and an API the
// control plane doesn't serve are both 404s, told apart by whether the error names the object.
func getErrorAs(k kind, err error, name string, t *target) *cliError {
	var se *apierrors.StatusError
	if errors.As(err, &se) && se.ErrStatus.Code == 404 {
		if se.ErrStatus.Details != nil && se.ErrStatus.Details.Name == name {
			return newCLIError(exitNotFound, fmt.Sprintf("no %s %q in %s", k.noun, name, t.where())).
				withFix(fmt.Sprintf("list the project's %ss with: datumctl iam %s list%s", k.noun, k.command, t.again()))
		}
		return notServedAs(k, t, err)
	}
	return classifyError(err)
}

// notServedError is notServedAs for an issuer.
func notServedError(t *target, err error) *cliError {
	return notServedAs(kindIssuer, t, err)
}

// notServedAs says the control plane doesn't serve kind k's API.
func notServedAs(k kind, t *target, err error) *cliError {
	return newCLIError(exitNotFound, fmt.Sprintf("%s doesn't serve %s (%s)", t.where(), k.plural, iamGroupVersion)).
		withFix(k.serving).withCause(err)
}
