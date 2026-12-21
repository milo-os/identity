package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

// stdinIsTerminal reports whether a confirmation can be answered: standard input is a terminal and CI isn't set.
func (a *app) stdinIsTerminal() bool {
	if _, ci := os.LookupEnv("CI"); ci {
		return false
	}
	f, ok := a.io.In.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// confirmTyped asks the user to type name before a destructive action. --yes skips it. Without a terminal and
// without --yes, it refuses, since nobody can type the name.
func (a *app) confirmTyped(name, prompt string, assumeYes bool) error {
	if assumeYes {
		return nil
	}
	if !a.interactive() {
		return newCLIError(exitAborted, "refusing to delete without confirmation: no terminal to confirm on").
			withFix("re-run with --yes to delete " + name + ".")
	}
	_, _ = fmt.Fprintln(a.io.ErrOut, prompt)
	_, _ = fmt.Fprintf(a.io.ErrOut, "Type the name %q to confirm: ", name)
	line, _ := bufio.NewReader(a.io.In).ReadString('\n')
	if strings.TrimSpace(line) != name {
		return newCLIError(exitAborted, "the name typed didn't match; nothing was deleted")
	}
	return nil
}
