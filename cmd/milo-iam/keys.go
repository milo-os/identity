package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"regexp"
	"strings"
)

// maxInlineKeySet is the API's limit on an inline key set, in bytes.
const maxInlineKeySet = 32768

// privateMember matches a private key member in a key set's raw text, as the API's own rule does: d, p, q, dp, dq,
// qi and oth for RSA and EC private keys, and k for symmetric keys, in any case.
var privateMember = regexp.MustCompile(`(?i)"(d|p|q|dp|dq|qi|oth|k)"\s*:`)

// privateNames are the same members, matched again after decoding, which also catches escaped names.
var privateNames = map[string]bool{"d": true, "p": true, "q": true, "dp": true, "dq": true, "qi": true, "oth": true, "k": true}

// keyInfo describes one key for display, never its material.
type keyInfo struct {
	KID  string
	Type string
	Alg  string
	// Size is the RSA modulus length in bits, or the curve.
	Size string
}

// readKeySet reads a JSON Web Key Set from path, or standard input for "-", and checks it before anything is sent.
// Errors name the file and the problem, never its content.
func readKeySet(path string, stdin io.Reader) (string, []keyInfo, error) {
	var raw []byte
	var err error
	if path == "-" {
		raw, err = io.ReadAll(io.LimitReader(stdin, maxInlineKeySet+1))
		path = "standard input"
	} else {
		raw, err = readCapped(path)
	}
	if err != nil {
		return "", nil, usageErrorf("cannot read the key set: %v", err)
	}
	keys, err := checkKeySet(raw, path)
	if err != nil {
		return "", nil, err
	}
	return strings.TrimSpace(string(raw)), keys, nil
}

func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxInlineKeySet+1))
}

// checkKeySet refuses a key set the API would refuse, and anything holding private key material: an issuer takes
// public keys only.
func checkKeySet(raw []byte, source string) ([]keyInfo, error) {
	if len(raw) > maxInlineKeySet {
		return nil, usageErrorf("the key set in %s is larger than %d bytes, the most an issuer accepts", source, maxInlineKeySet)
	}
	privateKey := usageErrorf("the key set in %s holds private key material (a member named d, p, q, dp, dq, qi, oth or k); nothing was sent", source).
		withFix("an issuer takes public keys only: export the public half of each key, and keep the private key where it is.")
	if privateMember.Match(raw) {
		return nil, privateKey
	}
	// The text is sent as it is, so every byte of it is checked: each member name, at every depth, decoded.
	var dup *duplicateMember
	switch err := scanJSON(raw); {
	case errors.Is(err, errPrivateMember):
		return nil, privateKey
	case errors.As(err, &dup):
		return nil, usageErrorf("the key set in %s names the member %q twice in one object; JSON Web Key Sets need unique names", source, dup.name)
	case err != nil:
		return nil, usageErrorf("the key set in %s isn't valid JSON: %s", source, jsonProblem(err))
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, usageErrorf("the key set in %s isn't a JSON object: %s", source, jsonProblem(err))
	}
	keysRaw, ok := doc["keys"]
	if !ok {
		return nil, usageErrorf("the key set in %s has no \"keys\" member", source)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(keysRaw, &entries); err != nil {
		return nil, usageErrorf("the key set in %s: \"keys\" must be an array of objects", source)
	}
	if len(entries) == 0 {
		return nil, usageErrorf("the key set in %s has no keys", source)
	}
	infos := make([]keyInfo, 0, len(entries))
	for i, entry := range entries {
		var k map[string]any
		if !bytes.HasPrefix(bytes.TrimSpace(entry), []byte("{")) || json.Unmarshal(entry, &k) != nil {
			return nil, usageErrorf("the key set in %s: key %d isn't a JSON object", source, i+1)
		}
		infos = append(infos, describeKey(k))
	}
	return infos, nil
}

// errPrivateMember: a private key member's name, found by scanJSON.
var errPrivateMember = errors.New("a private key member")

// duplicateMember: a member name repeated in one object, found by scanJSON.
type duplicateMember struct{ name string }

func (d *duplicateMember) Error() string {
	return fmt.Sprintf("member %q appears twice in one object", d.name)
}

// scanJSON reads one JSON document token by token, and refuses a member name that appears twice in one object, or a
// private key member's name at any depth, both as decoded (so escapes don't hide them), and anything after the
// document. A parser that keeps only the last of two members would otherwise check less than what is sent.
func scanJSON(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				nameTok, err := dec.Token()
				if err != nil {
					return err
				}
				name, _ := nameTok.(string)
				if privateNames[strings.ToLower(name)] {
					return errPrivateMember
				}
				if seen[name] {
					return &duplicateMember{name: name}
				}
				seen[name] = true
				if err := walk(); err != nil {
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token() // the closing delimiter
		return err
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return &json.SyntaxError{Offset: dec.InputOffset()}
	}
	return nil
}

// jsonProblem says what is wrong with a document without quoting it: encoding/json's syntax errors name an offset,
// and its other errors name types, never values.
func jsonProblem(err error) string {
	if se, ok := err.(*json.SyntaxError); ok {
		return fmt.Sprintf("invalid JSON at byte %d", se.Offset)
	}
	return "unexpected JSON structure"
}

// publishedKeys describes the keys in an issuer's status.keySet, the set consumers use.
func publishedKeys(keySet string) []keyInfo {
	if keySet == "" {
		return nil
	}
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal([]byte(keySet), &doc); err != nil {
		return nil
	}
	infos := make([]keyInfo, 0, len(doc.Keys))
	for _, k := range doc.Keys {
		infos = append(infos, describeKey(k))
	}
	return infos
}

func describeKey(k map[string]any) keyInfo {
	s := func(name string) string {
		v, _ := k[name].(string)
		return v
	}
	info := keyInfo{KID: s("kid"), Type: s("kty"), Alg: s("alg")}
	switch info.Type {
	case "RSA":
		if n, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s("n"), "=")); err == nil && len(n) > 0 {
			info.Size = fmt.Sprintf("%d bits", new(big.Int).SetBytes(n).BitLen())
		}
	case "EC", "OKP":
		info.Size = s("crv")
	}
	return info
}

// kids lists the keys' IDs, "(no kid)" for a key without one.
func kids(keys []keyInfo) string {
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		if k.KID == "" {
			ids = append(ids, "(no kid)")
		} else {
			ids = append(ids, k.KID)
		}
	}
	return printable(strings.Join(ids, ","))
}
