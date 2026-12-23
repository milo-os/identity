package main

import (
	"errors"
	"fmt"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// Exit codes are a contract that scripts branch on. 0 is success; each other code names one class of failure.
const (
	exitOK          = 0  // success
	exitError       = 1  // anything not classified below
	exitUsage       = 2  // invalid flags or arguments (IAM_USAGE)
	exitForbidden   = 3  // not authenticated, or not authorized (IAM_FORBIDDEN)
	exitNotFound    = 4  // no such issuer, or the API isn't served (IAM_NOT_FOUND)
	exitConflict    = 5  // the name is taken, or a write conflicted (IAM_CONFLICT)
	exitInvalid     = 6  // the API refused the object (IAM_INVALID)
	exitNotReady    = 7  // the controller reports the issuer not Ready after a wait (IAM_NOT_READY)
	exitUnavailable = 8  // the API couldn't be reached (IAM_UNAVAILABLE)
	exitAborted     = 9  // a confirmation was declined or impossible (IAM_ABORTED)
	exitTimeout     = 10 // the controller didn't report on a change in time (IAM_TIMEOUT)
)

// cliError is what commands return: the message, an optional fix, and the exit code. Run prints both through
// printable, so text from outside can't add a line; only a message built as lines (lined) keeps its newlines.
type cliError struct {
	code  int
	msg   string
	fix   string
	cause error
	lined bool
}

func (e *cliError) Error() string { return e.msg }
func (e *cliError) Unwrap() error { return e.cause }

func newCLIError(code int, msg string) *cliError {
	return &cliError{code: code, msg: msg}
}

func (e *cliError) withFix(fix string) *cliError {
	e.fix = fix
	return e
}

func (e *cliError) withCause(err error) *cliError {
	e.cause = err
	return e
}

func usageErrorf(format string, a ...any) *cliError {
	return newCLIError(exitUsage, fmt.Sprintf(format, a...))
}

// unknownSubcommandError refuses a mistyped verb (`issuer lst`) with exit 2 and the nearest matches, rather than
// printing help and exiting 0, which would let a mistyped script look as if it worked.
func unknownSubcommandError(cmd interface {
	CommandPath() string
	SuggestionsFor(string) []string
}, name string) *cliError {
	msg := fmt.Sprintf("unknown command %q for %q", name, cmd.CommandPath())
	if suggestions := cmd.SuggestionsFor(name); len(suggestions) > 0 {
		msg += "\n\nDid you mean this?\n\t" + strings.Join(suggestions, "\n\t")
	}
	// The typed name is quoted with %q, so it is escaped already; the suggestions are this plugin's command names.
	ce := newCLIError(exitUsage, msg)
	ce.lined = true
	return ce
}

// classifyError maps an error from an API call to an exit code and a fix. Callers that know more, such as which
// issuer was missing, return their own cliError and use this only for the rest.
func classifyError(err error) *cliError {
	if err == nil {
		return nil
	}
	var ce *cliError
	if errors.As(err, &ce) {
		return ce
	}
	var status apierrors.APIStatus
	if errors.As(err, &status) {
		message := printable(status.Status().Message)
		if message == "" {
			message = printable(err.Error())
		}
		switch status.Status().Code {
		case 401:
			return newCLIError(exitForbidden, "not authenticated: "+message).
				withFix("run `datumctl login`, or check the credentials in your kubeconfig.").withCause(err)
		case 403:
			return newCLIError(exitForbidden, "not authorized: "+message).
				withFix("check the project, and that your role in it allows this.").withCause(err)
		case 404:
			return newCLIError(exitNotFound, message).withCause(err)
		case 409:
			return newCLIError(exitConflict, "conflict: "+message).withCause(err)
		case 400, 422:
			return newCLIError(exitInvalid, "the API refused the request: "+message).withCause(err)
		}
	}
	if isConnectionError(err.Error()) {
		return newCLIError(exitUnavailable, "cannot reach the API: "+printable(err.Error())).
			withFix("check your connection and that you are logged in (`datumctl login`), or that --kubeconfig names a reachable control plane.").
			withCause(err)
	}
	return newCLIError(exitError, printable(err.Error())).withCause(err)
}

func isConnectionError(msg string) bool {
	m := strings.ToLower(msg)
	for _, s := range []string{
		"connection refused", "no such host", "i/o timeout", "dial tcp", "tls:", "x509:", "eof", "unable to connect",
	} {
		if strings.Contains(m, s) {
			return true
		}
	}
	return false
}
