package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"sigs.k8s.io/yaml"
)

// Output formats: a table for a person at a terminal; json and yaml print the API objects, the stable contract for
// scripts; name prints kind/name lines.
const (
	outputTable = "table"
	outputJSON  = "json"
	outputYAML  = "yaml"
	outputName  = "name"
)

func validOutputs() []string { return []string{outputTable, outputJSON, outputYAML, outputName} }

func isValidOutput(o string) bool {
	for _, v := range validOutputs() {
		if o == v {
			return true
		}
	}
	return false
}

// IOStreams carries data on Out and diagnostics and prompts on ErrOut, so `-o json > file` stays clean.
type IOStreams struct {
	In     io.Reader
	Out    io.Writer
	ErrOut io.Writer
}

func stdStreams() IOStreams {
	return IOStreams{In: os.Stdin, Out: os.Stdout, ErrOut: os.Stderr}
}

// table aligns columns with text/tabwriter.
type table struct {
	w *tabwriter.Writer
}

func newTable(out io.Writer, headers ...string) *table {
	t := &table{w: tabwriter.NewWriter(out, 0, 2, 3, ' ', 0)}
	t.row(headers...)
	return t
}

func (t *table) row(cells ...string) {
	printed := make([]string, len(cells))
	for i, c := range cells {
		printed[i] = printable(c)
	}
	_, _ = fmt.Fprintln(t.w, strings.Join(printed, "\t"))
}

// printable escapes, Go style, every rune strconv.IsPrint rejects: control characters (a newline, a tab, an escape
// sequence), and invisible format characters such as bidirectional overrides. Text the API returns can come from
// elsewhere (a key ID from the issuer's own server, a condition message, a claim's value), and printed as is, a
// newline would split a row or forge a line of output. JSON and YAML output print the objects unchanged.
func printable(s string) string {
	i := strings.IndexFunc(s, func(r rune) bool { return !strconv.IsPrint(r) })
	if i < 0 {
		return s
	}
	var b strings.Builder
	b.WriteString(s[:i])
	for _, r := range s[i:] {
		if strconv.IsPrint(r) {
			b.WriteRune(r)
			continue
		}
		q := strconv.QuoteRuneToASCII(r)
		b.WriteString(q[1 : len(q)-1])
	}
	return b.String()
}

func (t *table) flush() error { return t.w.Flush() }

// printObject writes an API object, or a list, as JSON or YAML, without metadata.managedFields (as kubectl does by
// default).
func printObject(out io.Writer, format string, obj map[string]any) error {
	obj = withoutManagedFields(obj)
	switch format {
	case outputJSON:
		b, err := json.MarshalIndent(obj, "", "    ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, string(b))
		return err
	case outputYAML:
		b, err := yaml.Marshal(obj)
		if err != nil {
			return err
		}
		_, err = out.Write(b)
		return err
	}
	return fmt.Errorf("printObject: unsupported format %q", format)
}

// withoutManagedFields returns obj, and each object in its items, without metadata.managedFields. It copies only
// what it changes.
func withoutManagedFields(obj map[string]any) map[string]any {
	out := make(map[string]any, len(obj))
	for k, v := range obj {
		out[k] = v
	}
	if md, ok := obj["metadata"].(map[string]any); ok {
		if _, has := md["managedFields"]; has {
			copied := make(map[string]any, len(md))
			for k, v := range md {
				if k != "managedFields" {
					copied[k] = v
				}
			}
			out["metadata"] = copied
		}
	}
	if items, ok := obj["items"].([]any); ok {
		cleaned := make([]any, len(items))
		for i, item := range items {
			if m, ok := item.(map[string]any); ok {
				cleaned[i] = withoutManagedFields(m)
			} else {
				cleaned[i] = item
			}
		}
		out["items"] = cleaned
	}
	return out
}

// orDash renders an empty cell as "-", so columns never collapse.
func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// age renders the time since t as kubectl does: 45s, 12m, 5h, 3d. A zero t is "-".
func age(t, now time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := now.Sub(t)
	switch {
	case d < 0:
		return "0s"
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}
