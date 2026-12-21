package main

import (
	"fmt"
	"net/url"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// The issuer's condition types and the reasons this plugin explains. Status comes from servers of different
// versions, so a field or reason may be absent or unknown here: an absent field renders as "-", and an unknown reason
// gets the general advice.
const (
	condReady          = "Ready"
	condDomainVerified = "DomainVerified"
	condDisabled       = "Disabled"
	condInUse          = "InUse"

	sourceDiscovery   = "Discovery"
	sourceExplicitURL = "ExplicitURL"
	sourceInline      = "Inline"
)

// condition is one status condition, read from an unstructured object.
type condition struct {
	Type, Status, Reason, Message string
	ObservedGeneration            int64
	LastTransitionTime            time.Time
}

func str(u *unstructured.Unstructured, fields ...string) string {
	v, _, _ := unstructured.NestedString(u.Object, fields...)
	return v
}

func observedGeneration(u *unstructured.Unstructured) int64 {
	v, _, _ := unstructured.NestedInt64(u.Object, "status", "observedGeneration")
	return v
}

func timeField(u *unstructured.Unstructured, fields ...string) time.Time {
	t, err := time.Parse(time.RFC3339, str(u, fields...))
	if err != nil {
		return time.Time{}
	}
	return t
}

func findCondition(u *unstructured.Unstructured, conditionType string) *condition {
	list, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok || m["type"] != conditionType {
			continue
		}
		c := &condition{Type: conditionType}
		c.Status, _ = m["status"].(string)
		c.Reason, _ = m["reason"].(string)
		c.Message, _ = m["message"].(string)
		c.ObservedGeneration, _, _ = unstructured.NestedInt64(m, "observedGeneration")
		if ts, ok := m["lastTransitionTime"].(string); ok {
			c.LastTransitionTime, _ = time.Parse(time.RFC3339, ts)
		}
		return c
	}
	return nil
}

func conditions(u *unstructured.Unstructured) []condition {
	var out []condition
	for _, t := range []string{condReady, condDomainVerified, condInUse, condDisabled} {
		if c := findCondition(u, t); c != nil {
			out = append(out, *c)
		}
	}
	return out
}

// source is where the issuer's keys come from; the API defaults it to Discovery.
func source(u *unstructured.Unstructured) string {
	if s := str(u, "spec", "oidc", "jwks", "source"); s != "" {
		return s
	}
	return sourceDiscovery
}

func issuerURI(u *unstructured.Unstructured) string { return str(u, "spec", "oidc", "issuerUri") }

func issuerHost(u *unstructured.Unstructured) string {
	parsed, err := url.Parse(issuerURI(u))
	if err != nil || parsed.Host == "" {
		return issuerURI(u)
	}
	return parsed.Hostname()
}

func specDisabled(u *unstructured.Unstructured) bool {
	v, _, _ := unstructured.NestedBool(u.Object, "spec", "disabled")
	return v
}

// behind reports whether the controller hasn't yet reported on the issuer's current spec.
func behind(u *unstructured.Unstructured) bool {
	return observedGeneration(u) < u.GetGeneration()
}

// cell renders a condition for a table: True, or its reason when it isn't True ("NoVerifiedDomain"), or "-" when the
// server reports no such condition.
func cell(u *unstructured.Unstructured, conditionType string) string {
	c := findCondition(u, conditionType)
	switch {
	case c == nil:
		return "-"
	case c.Status == "True":
		return "True"
	case conditionType == condInUse:
		return c.Status
	case c.Reason != "":
		return c.Reason
	default:
		return c.Status
	}
}

// readyCell is the READY column: Deleting, Pending (the controller hasn't reported on the current spec), or the
// Ready condition's cell.
func readyCell(u *unstructured.Unstructured) string {
	switch {
	case u.GetDeletionTimestamp() != nil:
		return "Deleting"
	case findCondition(u, condReady) == nil || behind(u):
		return "Pending"
	}
	return cell(u, condReady)
}

// nextStep says what to do about the issuer's state, or "" when nothing needs doing. Each step is safe to follow as
// written; suggested commands end with again, so they act on the same project through the same connection.
func nextStep(u *unstructured.Unstructured, again string) string {
	name := u.GetName()
	ready := findCondition(u, condReady)
	switch {
	case u.GetDeletionTimestamp() != nil:
		return "The issuer is being deleted."
	case ready == nil && observedGeneration(u) == 0:
		return "The controller hasn't reported on this issuer yet. If that lasts more than a few minutes, the " +
			"control plane may not run the issuer controller."
	case behind(u):
		return "The controller hasn't reported on the latest change yet; check again shortly."
	case specDisabled(u):
		return fmt.Sprintf("The issuer is disabled; consumers refuse its tokens once they read the change. To enable "+
			"it: datumctl iam issuer enable %s%s", name, again)
	case ready == nil:
		return ""
	case ready.Status != "True":
		return notReadyStep(u, ready.Reason, again)
	}
	switch ready.Reason {
	case "DiscoveryFailed", "DiscoveryIssuerMismatch", "KeySetFetchFailed":
		// Ready while the last keys are kept: the failed refresh comes before anything else, since the keys expire.
		return "The last refresh of its keys failed (see the Ready message). The keys from the last successful fetch " +
			"stay in use until the time the Ready message gives; fix what it names before then."
	case "KeysDropped":
		return "Some keys were dropped (see the Ready message), so tokens they signed are refused."
	}
	if d := findCondition(u, condDomainVerified); d != nil && d.Status == "False" {
		host := issuerHost(u)
		if inUse := findCondition(u, condInUse); inUse != nil && inUse.Status == "True" {
			// A rule's issuer, such as a managed cluster's, may have a host no customer can verify: point at the rule,
			// not at a Domain. InUse is what the controller last saw, and says nothing about whether the rule is accepted.
			return fmt.Sprintf("The controller last saw an enabled network rule for this issuer; check that the rule "+
				"is accepted. Network joins through rules don't need a verified Domain, but features that do refuse "+
				"its tokens, since its host %s isn't one.", host)
		}
		return fmt.Sprintf("Its host %s isn't a verified Domain of this project. Features that require a verified "+
			"domain refuse its tokens; create and verify a Domain for %s if you need them.", host, host)
	}
	return ""
}

func notReadyStep(u *unstructured.Unstructured, reason, again string) string {
	name, host := u.GetName(), issuerHost(u)
	switch reason {
	case "NotInUse":
		return "Key fetching is idle. An enabled network rule for this issuer or a verified Domain for its host " +
			"starts fetching."
	case "NoVerifiedDomain":
		return fmt.Sprintf("Keys are fetched only once %s is a verified Domain of this project. Create a Domain "+
			"for %s and verify it.", host, host)
	case "KeySourceNotSupported":
		return "This control plane doesn't fetch keys from a URL yet. Register the issuer with its public keys " +
			"pasted instead (issuer create --keys-file)."
	case "NoUsableKeys":
		if source(u) == sourceInline {
			return fmt.Sprintf("None of the pasted keys can be used (see the Ready message). Fix the key set, then: "+
				"datumctl iam issuer set-keys %s --keys-file FILE%s", name, again)
		}
		return "None of the keys the issuer publishes can be used (see the Ready message)."
	case "DiscoveryFailed":
		return fmt.Sprintf("The discovery document %s/.well-known/openid-configuration couldn't be fetched (see the "+
			"Ready message). It must be served over HTTPS on port 443, from a public address, without redirects.",
			issuerURI(u))
	case "DiscoveryIssuerMismatch":
		return fmt.Sprintf("The discovery document's issuer must equal %s exactly, including any trailing slash.",
			issuerURI(u))
	case "KeySetFetchFailed":
		return "The key fetch failed (see the Ready message). Fix what it names; the controller retries on its own."
	case "KeySetStale":
		return "No key fetch has succeeded for longer than the controller keeps a key set, so the keys were cleared " +
			"(see the Ready message). The next successful fetch restores them."
	case "DomainsUnreadable":
		return "This project's Domains can't be read, so the controller can't confirm the issuer's host is " +
			"verified. If it lasts, check the project's Domains."
	case "Disabled":
		return fmt.Sprintf("The issuer is disabled. To enable it: datumctl iam issuer enable %s%s", name, again)
	}
	return "See the Ready condition's message."
}
