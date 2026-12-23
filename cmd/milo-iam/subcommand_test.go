package main

import (
	"bytes"
	"strings"
	"testing"
)

func execRoot(args ...string) (string, error) {
	out := &bytes.Buffer{}
	root := newRootCommand(IOStreams{In: strings.NewReader(""), Out: out, ErrOut: out})
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), err
}

// A script can tell the plugin is installed from `datumctl iam --help` naming the issuer commands.
func TestHelpNamesTheIssuerCommands(t *testing.T) {
	out, err := execRoot("--help")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "issuer") {
		t.Errorf("help doesn't name issuer:\n%s", out)
	}
	out, err = execRoot("issuer", "--help")
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"create", "list", "show", "disable", "enable", "set-keys", "delete"} {
		if !strings.Contains(out, verb) {
			t.Errorf("issuer help doesn't name %s", verb)
		}
	}
}

func TestUnknownCommandsExitWithUsage(t *testing.T) {
	cases := map[string][]string{
		"a mistyped noun":   {"isuer"},
		"a mistyped verb":   {"issuer", "lst"},
		"an unknown flag":   {"issuer", "list", "--nope"},
		"a bad output":      {"issuer", "list", "-o", "xml"},
		"a missing name":    {"issuer", "show"},
		"watch with json":   {"issuer", "list", "--watch", "-o", "json"},
		"an extra argument": {"version", "x"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := execRoot(args...)
			if code := exitCode(err); code != exitUsage {
				t.Errorf("exit code %d (%v), want %d", code, err, exitUsage)
			}
		})
	}
}

// --help comes before other flags too: cobra doesn't otherwise know, while finding the command, that --help takes no
// value, and took the next flag as its value.
func TestHelpBeforeOtherFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--help", "--kubeconfig", "kc"},
		{"issuer", "--help", "--project", "p"},
		{"issuer", "list", "--help", "-o", "json"},
	} {
		out, err := execRoot(args...)
		if err != nil || !strings.Contains(out, "Usage:") {
			t.Errorf("%v: %v\n%s", args, err, out)
		}
	}
}

func TestMistypedVerbSuggests(t *testing.T) {
	_, err := execRoot("issuer", "lst")
	if err == nil || !strings.Contains(err.Error(), "list") {
		t.Errorf("got %v, want a suggestion of list", err)
	}
}

func TestBareNounPrintsHelp(t *testing.T) {
	if _, err := execRoot("issuer"); err != nil {
		t.Errorf("bare issuer: %v", err)
	}
}

func TestManifest(t *testing.T) {
	m := pluginManifest()
	if m.Name != "iam" || m.APIVersion != 1 || m.MinAPIVersion != 1 || m.MinDatumctlVersion != "v0.23.0" || m.Version != pluginVersion {
		t.Errorf("manifest %+v", m)
	}
}

func TestRenderExit(t *testing.T) {
	out := &bytes.Buffer{}
	code := renderExit(IOStreams{ErrOut: out}, usageErrorf("bad").withFix("do this"))
	if code != exitUsage || out.String() != "Error: bad\nFix:   do this\n" {
		t.Errorf("code %d, output %q", code, out.String())
	}
}
