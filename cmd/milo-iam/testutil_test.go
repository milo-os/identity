package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"
)

var testNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// fakeServer is a fake dynamic client that acts as the API server does where these commands rely on it: a create
// sets generation 1, and a patch that changes the spec raises it; every write sets a new resource version, and a
// patch naming a resource version other than the stored one is refused with a conflict. The fake applies no
// defaults and no validation, so tests set every field they read. controller, when set, plays the issuer controller: it runs after each create or
// patch, after the response is formed, and may write status, as a controller does between two requests.
type fakeServer struct {
	t          *testing.T
	client     *dynamicfake.FakeDynamicClient
	controller func(u *unstructured.Unstructured)
	rv         int
}

// nextRV is a new resource version, as the API server sets on each write.
func (fs *fakeServer) nextRV() string {
	fs.rv++
	return strconv.Itoa(100 + fs.rv)
}

func newFakeServer(t *testing.T, objs ...*unstructured.Unstructured) *fakeServer {
	t.Helper()
	runtimeObjs := make([]runtime.Object, len(objs))
	for i, o := range objs {
		runtimeObjs[i] = o
	}
	c := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		issuerGVR: "WorkloadIdentityIssuerList",
	}, runtimeObjs...)
	fs := &fakeServer{t: t, client: c}
	react := clienttesting.ObjectReaction(c.Tracker())
	for _, gvr := range []schema.GroupVersionResource{issuerGVR} {
		c.PrependReactor("create", gvr.Resource, func(action clienttesting.Action) (bool, runtime.Object, error) {
			obj := action.(clienttesting.CreateAction).GetObject().(*unstructured.Unstructured)
			obj.SetGeneration(1)
			obj.SetUID(types.UID("uid-" + obj.GetName()))
			obj.SetResourceVersion(fs.nextRV())
			handled, out, err := react(action)
			if err != nil || !handled {
				return handled, out, err
			}
			fs.afterWrite(gvr, out)
			return true, out, nil
		})
		c.PrependReactor("patch", gvr.Resource, func(action clienttesting.Action) (bool, runtime.Object, error) {
			patch := action.(clienttesting.PatchAction)
			before, err := c.Tracker().Get(gvr, "", patch.GetName())
			if err != nil {
				return true, nil, err
			}
			var precondition struct {
				Metadata struct {
					ResourceVersion string `json:"resourceVersion"`
				} `json:"metadata"`
			}
			_ = json.Unmarshal(patch.GetPatch(), &precondition)
			if rv := precondition.Metadata.ResourceVersion; rv != "" && rv != before.(*unstructured.Unstructured).GetResourceVersion() {
				return true, nil, apierrors.NewConflict(gvr.GroupResource(), patch.GetName(),
					errors.New("the object has been modified; please apply your changes to the latest version and try again"))
			}
			handled, out, err := react(action)
			if err != nil || !handled {
				return handled, out, err
			}
			u := out.(*unstructured.Unstructured)
			if !equality.Semantic.DeepEqual(before.(*unstructured.Unstructured).Object["spec"], u.Object["spec"]) {
				u.SetGeneration(u.GetGeneration() + 1)
			}
			u.SetResourceVersion(fs.nextRV())
			if err := c.Tracker().Update(gvr, u, ""); err != nil {
				return true, nil, err
			}
			fs.afterWrite(gvr, u)
			return true, u, nil
		})
	}
	return fs
}

func (fs *fakeServer) afterWrite(gvr schema.GroupVersionResource, written runtime.Object) {
	if fs.controller == nil {
		return
	}
	u := written.(*unstructured.Unstructured).DeepCopy()
	fs.controller(u)
	u.SetResourceVersion(fs.nextRV())
	if err := fs.client.Tracker().Update(gvr, u, ""); err != nil {
		fs.t.Errorf("the fake controller's status write failed: %v", err)
	}
}

// get reads an issuer from the fake's store.
func (fs *fakeServer) get(name string) *unstructured.Unstructured {
	fs.t.Helper()
	obj, err := fs.client.Tracker().Get(issuerGVR, "", name)
	if err != nil {
		fs.t.Fatalf("get %s: %v", name, err)
	}
	return obj.(*unstructured.Unstructured)
}

// reportReady plays a controller that has verified the issuer's keys: Ready True, the inline keys published (or
// keySet otherwise), Disabled following the spec.
func reportReady(keySet string) func(u *unstructured.Unstructured) {
	return func(u *unstructured.Unstructured) {
		published := keySet
		if inline := str(u, "spec", "oidc", "jwks", "inline"); inline != "" {
			published = inline
		}
		report(u, true, "KeySetVerified", "the key set is verified", published)
	}
}

// reportNotReady plays a controller that reports the issuer not Ready for reason.
func reportNotReady(reason, message string) func(u *unstructured.Unstructured) {
	return func(u *unstructured.Unstructured) { report(u, false, reason, message, "") }
}

// report writes the status a controller writes for the issuer's current generation.
func report(u *unstructured.Unstructured, ready bool, reason, message, keySet string) {
	gen := u.GetGeneration()
	readyStatus := "False"
	if ready {
		readyStatus = "True"
	}
	disabled, disabledReason := "False", "Enabled"
	if specDisabled(u) {
		disabled, disabledReason = "True", "Disabled"
		readyStatus, reason, message, keySet = "False", "Disabled", "spec.disabled is set", ""
	}
	status := map[string]any{
		"observedGeneration": gen,
		"conditions": []any{
			conditionMap("Ready", readyStatus, reason, message, gen),
			conditionMap("Disabled", disabled, disabledReason, "", gen),
		},
	}
	if keySet != "" {
		status["keySet"] = keySet
		status["keySetGeneration"] = int64(1)
	}
	u.Object["status"] = status
}

func conditionMap(conditionType, status, reason, message string, gen int64) map[string]any {
	return map[string]any{
		"type": conditionType, "status": status, "reason": reason, "message": message,
		"observedGeneration": gen, "lastTransitionTime": testNow.Add(-5 * time.Minute).Format(time.RFC3339),
	}
}

// newIssuer builds an issuer as the API server stores it, with no status.
func newIssuer(name, uri, src string) *unstructured.Unstructured {
	jwks := map[string]any{"source": src}
	switch src {
	case sourceExplicitURL:
		jwks["explicitUrl"] = uri + "/keys"
	case sourceInline:
		jwks["inline"] = `{"keys":[]}`
	}
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": iamGroupVersion,
		"kind":       issuerKind,
		"metadata": map[string]any{
			"name": name, "uid": "uid-" + name, "generation": int64(1), "resourceVersion": "1",
			"creationTimestamp": testNow.Add(-2 * time.Hour).Format(time.RFC3339),
		},
		"spec": map[string]any{"oidc": map[string]any{"issuerUri": uri, "jwks": jwks}},
	}}
	return u
}

// withStatus adds conditions, each "Type=Status/Reason", observed at the issuer's generation.
func withStatus(u *unstructured.Unstructured, keySet string, conds ...string) *unstructured.Unstructured {
	gen := u.GetGeneration()
	list := make([]any, 0, len(conds))
	for _, c := range conds {
		typ, rest, _ := strings.Cut(c, "=")
		status, reason, _ := strings.Cut(rest, "/")
		list = append(list, conditionMap(typ, status, reason, "message for "+typ, gen))
	}
	status := map[string]any{"observedGeneration": gen, "conditions": list}
	if keySet != "" {
		status["keySet"] = keySet
	}
	u.Object["status"] = status
	return u
}

// testApp runs commands against a fake server, with buffers for streams.
type testApp struct {
	app *app
	out *bytes.Buffer
	err *bytes.Buffer
}

func newTestApp(fs *fakeServer, stdin string) *testApp {
	out, errOut := &bytes.Buffer{}, &bytes.Buffer{}
	a := &app{
		io:          IOStreams{In: strings.NewReader(stdin), Out: out, ErrOut: errOut},
		opts:        &globalOptions{output: outputTable},
		now:         func() time.Time { return testNow },
		interactive: func() bool { return false },
	}
	a.clientFactory = func() (dynamic.Interface, *target, error) {
		return fs.client, &target{mode: modeDatum, project: "acme-prod"}, nil
	}
	return &testApp{app: a, out: out, err: errOut}
}

// run executes the command tree with args, returning the error main would render.
func (ta *testApp) run(args ...string) error {
	root := buildRoot(ta.app)
	root.SetOut(ta.out)
	root.SetErr(ta.err)
	root.SetArgs(args)
	return root.Execute()
}

// testKeySet returns a public JSON Web Key Set with a fresh 2048-bit RSA key for each kid.
func testKeySet(t *testing.T, kids ...string) string {
	t.Helper()
	keys := make([]string, 0, len(kids))
	for _, kid := range kids {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
		keys = append(keys, fmt.Sprintf(`{"kty":"RSA","kid":%q,"alg":"RS256","use":"sig","n":%q,"e":"AQAB"}`, kid, n))
	}
	return `{"keys":[` + strings.Join(keys, ",") + `]}`
}

// exitCode is the code main would exit with for err.
func exitCode(err error) int {
	if err == nil {
		return exitOK
	}
	return toCLIError(err).code
}
