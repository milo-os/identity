package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSecret stands in for private key material; no message may ever contain it.
const fakeSecret = "FAKE-PRIVATE-VALUE-NOT-A-KEY"

func TestCheckKeySetRefusesPrivateMembers(t *testing.T) {
	public := `"kty":"RSA","kid":"k1","n":"sXch","e":"AQAB"`
	var cases []string
	for _, name := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
		for _, spelled := range []string{name, strings.ToUpper(name)} {
			cases = append(cases,
				`{"keys":[{`+public+`,"`+spelled+`":"`+fakeSecret+`"}]}`,
				`{"keys":[{`+public+`,"`+spelled+"\"\n\t :\""+fakeSecret+`"}]}`)
		}
	}
	// An escaped member name gets past a pattern on the raw text; decoding catches it.
	cases = append(cases, `{"keys":[{`+public+`,"\u0064":"`+fakeSecret+`"}]}`)
	for _, raw := range cases {
		_, err := checkKeySet([]byte(raw), "keys.json")
		if err == nil {
			t.Errorf("accepted a private member: %s", raw)
			continue
		}
		ce := toCLIError(err)
		if ce.code != exitUsage || !strings.Contains(ce.msg, "private key material") {
			t.Errorf("for %s: got %d %q", raw, ce.code, ce.msg)
		}
		if strings.Contains(ce.msg+ce.fix, fakeSecret) {
			t.Errorf("the error repeats the file's content: %q", ce.msg)
		}
	}
}

// What is sent is the text itself, so every part of it is checked, not only what a parser keeps: two "keys"
// members (the first hiding an escaped private member), a member repeated in a key, a private member nested
// deeper, and a key that isn't an object.
func TestCheckKeySetChecksEveryByteSent(t *testing.T) {
	cases := map[string]struct{ raw, want string }{
		"two keys members, the first with an escaped private member": {
			`{"keys":[{"kty":"RSA","n":"sXch","e":"AQAB","\u0064":"` + fakeSecret + `"}],"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b"}]}`,
			"private key material"},
		"two keys members": {
			`{"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b"}],"keys":[{"kty":"EC","crv":"P-256","x":"c","y":"d"}]}`,
			`names the member "keys" twice`},
		"a member repeated in a key": {`{"keys":[{"kty":"EC","kty":"RSA","crv":"P-256","x":"a","y":"b"}]}`, `"kty" twice`},
		"a private member nested deeper": {`{"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b","ext":{"\u006b":"` + fakeSecret + `"}}]}`,
			"private key material"},
		"a null key":             {`{"keys":[null]}`, "key 1 isn't a JSON object"},
		"a key that is a string": {`{"keys":["` + fakeSecret + `"]}`, "key 1 isn't a JSON object"},
	}
	for name, tc := range cases {
		_, err := checkKeySet([]byte(tc.raw), "keys.json")
		if exitCode(err) != exitUsage || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want a usage error saying %q", name, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error()+toCLIError(err).fix, fakeSecret) {
			t.Errorf("%s: the error repeats the file's content", name)
		}
	}
}

func TestCheckKeySetRefusesWhatTheAPIRefuses(t *testing.T) {
	cases := map[string]string{
		"not JSON":       "-----BEGIN PRIVATE KEY-----\n" + fakeSecret + "\n-----END PRIVATE KEY-----",
		"trailing data":  `{"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b"}]} ` + fakeSecret,
		"no keys member": `{"jwks":[]}`,
		"keys not array": `{"keys":{"kty":"EC"}}`,
		"empty keys":     `{"keys":[]}`,
		"too large":      `{"keys":[{"kty":"EC","x":"` + strings.Repeat("a", maxInlineKeySet) + `"}]}`,
	}
	for name, raw := range cases {
		_, err := checkKeySet([]byte(raw), "keys.json")
		if exitCode(err) != exitUsage {
			t.Errorf("%s: got %v, want a usage error", name, err)
			continue
		}
		if strings.Contains(err.Error(), fakeSecret) {
			t.Errorf("%s: the error repeats the file's content: %q", name, err)
		}
	}
}

func TestCheckKeySetDescribesPublicKeys(t *testing.T) {
	rsa := testKeySet(t, "rsa-1")
	ec := `{"keys":[{"kty":"EC","kid":"ec-1","alg":"ES256","crv":"P-256","x":"a","y":"b"}]}`
	for raw, want := range map[string]keyInfo{
		rsa: {KID: "rsa-1", Type: "RSA", Alg: "RS256", Size: "2048 bits"},
		ec:  {KID: "ec-1", Type: "EC", Alg: "ES256", Size: "P-256"},
	} {
		keys, err := checkKeySet([]byte(raw), "keys.json")
		if err != nil {
			t.Fatalf("refused a public key set: %v", err)
		}
		if len(keys) != 1 || keys[0] != want {
			t.Errorf("got %+v, want %+v", keys, want)
		}
	}
}

func TestReadKeySetFromFileAndStandardInput(t *testing.T) {
	set := testKeySet(t, "k1")
	path := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(path, []byte("\n"+set+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, keys, err := readKeySet(path, nil)
	if err != nil || raw != set || kids(keys) != "k1" {
		t.Errorf("from a file: %q %v %v", raw, keys, err)
	}
	raw, _, err = readKeySet("-", strings.NewReader(set))
	if err != nil || raw != set {
		t.Errorf("from standard input: %q %v", raw, err)
	}
	if _, _, err := readKeySet(filepath.Join(t.TempDir(), "missing.json"), nil); exitCode(err) != exitUsage {
		t.Errorf("a missing file: %v", err)
	}
}
