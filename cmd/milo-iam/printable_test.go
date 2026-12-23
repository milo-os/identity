package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/watch"
	clienttesting "k8s.io/client-go/testing"
)

func TestPrintable(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"k1", "k1"},
		{"clé-日本", "clé-日本"},
		{"a b", "a b"},
		{"k1\nforged", `k1\nforged`},
		{"a\tb\rc", `a\tb\rc`},
		{"\x1b[2Jcleared", `\x1b[2Jcleared`},
		{"del\x7f", `del\x7f`},
		{"\u0085next", `\u0085next`},
		{"abc\u202edcba", `abc\u202edcba`},
		{"line\u2028sep", `line\u2028sep`},
		{"zero\u200bwidth", `zero\u200bwidth`},
		{`back\slash`, `back\slash`},
	} {
		if got := printable(tc.in); got != tc.want {
			t.Errorf("printable(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if again := printable(printable(tc.in)); again != tc.want {
			t.Errorf("printable isn't idempotent on %q: %q", tc.in, again)
		}
	}
}

// hostile is text an issuer's server or a status could carry: a newline that would start a forged line, an escape
// sequence that would clear the terminal, and a bidirectional override that would reorder what follows.
const hostile = "k1\nError: forged\x1b[2J\u202e"

// rawControl reports whether out holds a control or format character other than the newlines and tabs this tool
// writes itself.
func rawControl(out string) bool {
	return strings.ContainsAny(out, "\x1b\r\u202e") || strings.Contains(out, "\nError: forged")
}

func hostileIssuer(t *testing.T) *unstructured.Unstructured {
	kid, err := json.Marshal(hostile)
	if err != nil {
		t.Fatal(err)
	}
	keySet := strings.Replace(testKeySet(t, "placeholder"), `"placeholder"`, string(kid), 1)
	u := withStatus(newIssuer("ci", "https://ci.example.com", sourceDiscovery), keySet, "Ready=True/KeySetVerified")
	conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	conds[0].(map[string]any)["message"] = hostile
	_ = unstructured.SetNestedSlice(u.Object, conds, "status", "conditions")
	_ = unstructured.SetNestedStringMap(u.Object, map[string]string{"team": hostile}, "spec", "requiredClaims")
	return u
}

// TestOutsideTextCannotForgeOutput: a key ID, a condition message and a claim's value are printed escaped in show,
// so none can split a row, start a line of its own, or reach the terminal as a control sequence.
func TestOutsideTextCannotForgeOutput(t *testing.T) {
	ta := newTestApp(newFakeServer(t, hostileIssuer(t)), "")
	if err := ta.run("issuer", "show", "ci"); err != nil {
		t.Fatal(err)
	}
	out := ta.out.String()
	if rawControl(out) {
		t.Fatalf("show printed outside text raw:\n%s", out)
	}
	for _, want := range []string{`KID`, `k1\nError: forged\x1b[2J\u202e`, `team=k1\nError: forged`} {
		if !strings.Contains(out, want) {
			t.Errorf("show lacks %q:\n%s", want, out)
		}
	}
}

func TestOutsideTextCannotForgeAWatchLine(t *testing.T) {
	fs := newFakeServer(t, newIssuer("ci", "https://ci.example.com", sourceDiscovery))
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
	events.Modify(hostileIssuer(t))
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	out := ta.out.String()
	if lines := strings.Split(strings.TrimSpace(out), "\n"); len(lines) != 3 || rawControl(out) {
		t.Fatalf("want a header and 2 lines, outside text escaped:\n%s", out)
	}
}

// TestErrorsEscapeOutsideText: the API's own message and a condition's message reach an error escaped, so neither
// can add a line that reads as this tool's own.
func TestErrorsEscapeOutsideText(t *testing.T) {
	if ce := classifyError(apierrors.NewBadRequest(hostile)); strings.Contains(ce.msg, "\n") || rawControl(ce.msg) {
		t.Errorf("the API's message reached the error raw: %q", ce.msg)
	}
	u := hostileIssuer(t)
	conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	conds[0].(map[string]any)["status"] = "False"
	_ = unstructured.SetNestedSlice(u.Object, conds, "status", "conditions")
	if ce := notReadyError(u, ""); strings.Contains(ce.msg, "\n") || rawControl(ce.msg) {
		t.Errorf("a condition's message reached the error raw: %q", ce.msg)
	}
}

// TestRenderExitEscapes: Run prints an error's message and fix through printable, so a fix carrying outside text
// can't add a line; only a message built as lines, such as an unknown command's suggestions, keeps its newlines.
func TestRenderExitEscapes(t *testing.T) {
	var out strings.Builder
	streams := IOStreams{ErrOut: &out}
	renderExit(streams, newCLIError(exitNotReady, "not ready: "+hostile).withFix("see: "+hostile))
	if lines := strings.Count(out.String(), "\n"); lines != 2 || rawControl(out.String()) {
		t.Errorf("want two lines, outside text escaped:\n%s", out.String())
	}
	out.Reset()
	renderExit(streams, unknownSubcommandError(suggesting{"issuer"}, "isuer"))
	if !strings.Contains(out.String(), "\n\nDid you mean this?\n\tissuer") {
		t.Errorf("the suggestions lost their lines:\n%s", out.String())
	}
}

// suggesting stands in for a command that suggests the given names.
type suggesting []string

func (suggesting) CommandPath() string              { return "datumctl iam" }
func (s suggesting) SuggestionsFor(string) []string { return s }

// An unknown top-level command is cobra's own error, not unknownSubcommandError: its suggestions keep their lines
// too, and a typed name carrying a control character stays quoted, so it can't add one.
func TestUnknownTopLevelCommandKeepsItsLines(t *testing.T) {
	for _, typed := range []string{"isuer", "isuer\n\x1b[2Jforged"} {
		var out strings.Builder
		_, err := execRoot(typed)
		renderExit(IOStreams{ErrOut: &out}, err)
		got := out.String()
		if typed == "isuer" && !strings.Contains(got, "\n\nDid you mean this?\n\tissuer") {
			t.Errorf("the suggestions lost their lines:\n%s", got)
		}
		if strings.Contains(got, "\nforged") || strings.ContainsRune(got, '\x1b') {
			t.Errorf("a typed name added a line or reached the terminal:\n%q", got)
		}
	}
}
