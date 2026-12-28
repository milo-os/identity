# milo-iam

The IAM plugin for `datumctl`. It registers and manages a project's workload identity issuers: the token issuers
your workloads already have, such as a Kubernetes cluster, a CI platform or your identity provider. Registering an
issuer lets Datum verify the tokens it signs. What those tokens may do is granted separately, by the services that
accept them.

It presents the `iam.miloapis.com/v1alpha1` API with the API's own nouns, so `datumctl iam issuer` acts on
`WorkloadIdentityIssuer` objects.

## Build

```bash
task plugin:build   # or: go build -o bin/milo-iam ./cmd/milo-iam
```

## Commands

```text
milo-iam issuer create NAME --issuer-url URL [--discovery | --jwks-url URL | --keys-file FILE]
                       [--required-claim NAME=VALUE ...] [--max-token-lifetime DURATION]
                       [--wait [--timeout DURATION]] [--dry-run] [--force]
milo-iam issuer list [--watch]
milo-iam issuer show NAME
milo-iam issuer disable NAME [--no-wait] [--timeout DURATION]
milo-iam issuer enable NAME [--no-wait] [--timeout DURATION] [--force]
milo-iam issuer set-keys NAME --keys-file FILE [--switch-to-inline] [--no-wait] [--timeout DURATION]
milo-iam issuer delete NAME [--yes]
milo-iam version
```

`--issuer-uri`, the API field's name, is accepted as the same flag as `--issuer-url`.

Aliases: `issuers` for `issuer`, `ls` for `list`, `describe` for `show`, `rm` for `delete`.

Every command takes `--project`, `--kubeconfig` and `-o table|json|yaml|name`.

### Registering an issuer

An issuer's URL must equal its tokens' `iss` claim exactly. Its signing keys come from one of three places:

| Flag | Keys from |
|---|---|
| `--discovery` (the default) | the key set its discovery document names |
| `--jwks-url URL` | a key set URL, for an issuer without a discovery document |
| `--keys-file FILE` | public keys pasted in, as a JSON Web Key Set (`-` reads standard input) |

Keys from a URL are fetched where the control plane's key fetching is on. Where it is off, an issuer with no fetched
keys reports `KeySourceNotSupported`; one with fetched keys keeps them until the controller's grace ends (`Ready`,
`KeySetFetchFailed`), then reports `KeySetStale`. Either way, paste its keys with `issuer set-keys --switch-to-inline`,
which keeps the issuer, its UID, required claims and token lifetime; paste every key the issuer signs with now, since a
token signed by a key left out is refused. The issuer then stops following its own key rotation. Pasted keys must be
updated when the issuer rotates them, with `issuer set-keys`.

```bash
# A Kubernetes cluster's issuer, with its public keys pasted in
kubectl get --raw /openid/v1/jwks > cluster-keys.json
datumctl iam issuer create build-cluster \
  --issuer-url https://oidc.build.example.com --keys-file cluster-keys.json --wait
```

`issuer create` returns once the issuer is registered. `--wait` waits until the controller reports on it, and fails
unless it is Ready.

### Reading status

`issuer list` shows each issuer's state. `issuer show` adds the keys it publishes (IDs, types and sizes, never key
material), its conditions, and what to do next, for example:

```text
Next step:           The last refresh of its keys failed (see the Ready message). The keys from the last successful fetch stay in use until the time the Ready message gives; fix what it names before then.
```

`issuer list --watch` prints one line each time an issuer's state changes, until interrupted.

## Choosing the project

Issuers belong to a project. The plugin acts on datumctl's active project, and `--project` chooses another, in either
position:

```bash
datumctl --project acme-prod iam issuer list
datumctl iam issuer list --project acme-prod
```

The same holds with `--kubeconfig`. With no project, a command fails before any request and says how to choose one,
reads included: an issuer written to Milo's own API or an organization's control plane would land outside every
project. datumctl passes no project for an organization or platform-wide scope, so those fail too. The leading form
needs datumctl 0.23.0 or later.

Commands the plugin suggests, such as `issuer enable NAME` in a next step, end with the same `--project`, datumctl
`--session` and `--kubeconfig` the command ran with, quoted for a shell, so a pasted suggestion acts on the same
project in the same environment rather than on whichever session is active.

## Transport

1. **Through datumctl.** datumctl passes the active context in `DATUM_*` environment variables. The plugin asks
   datumctl's credentials helper for a short-lived token before each request, and never stores it. Requests go to
   `https://<api host>/apis/resourcemanager.miloapis.com/v1alpha1/projects/<project>/control-plane`; the token is sent
   to that host only, and the plugin refuses redirects.
2. **With `--kubeconfig PATH`,** for a control plane reached directly. The project is chosen as above, and requests
   go to its control plane on the kubeconfig's server. A kubeconfig whose server already names a project's control
   plane is used as is when that is the chosen project, and refused when it names another. Under datumctl, the
   project must come from datumctl or `--project`; only when the plugin runs on its own, with no project chosen, does
   such a kubeconfig choose its own.

Without either, a command fails and says how to run it.

Every request sends `User-Agent: datumctl-iam/<version> (<os>/<arch>)`, which Datum's activity log uses to name the
client.

## Safety

- **Keys:** `--keys-file` is checked before anything is sent, every byte of it, since the file's text is what is sent.
  A key set holding private key material (a member named `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth` or `k`, in any case,
  escaped, at any depth), a member name repeated in one object, or a key that isn't an object is refused, and no error
  repeats the file's content. When the API refuses a write that carries keys, the error gives the status code and
  the fields refused, never the server's message, which can repeat the keys. An empty `--keys-file` or `--jwks-url`
  is refused rather than read as unset.
- **Rotating:** `set-keys` refuses an issuer whose keys come from a URL unless `--switch-to-inline`, and then warns
  that the issuer stops following its own rotation. It writes only the issuer it read. If the issuer is recreated, or
  its keys change, between the read and the write, it changes nothing and exits 5. It fails (exit 7) when a key it
  sent isn't published in the issuer's status. The default wait checks publication in status only: confirm the
  rollout to consumers before switching signers (`--no-wait` skips even that check).
- **One address, one enabled issuer:** `issuer create` and `issuer enable` refuse an address another enabled issuer in
  the project already has (exit 5), naming it, since consumers leave out both of two such issuers. A disabled one is no
  rival, so an issuer can be replaced: disable it, create the new one, then delete the old. `--force` skips this check
  and no other, a failed read of the issuers fails the command, and `--dry-run` checks nothing. The check reads first,
  so two commands at once can both pass it.
- **Enabling:** `issuer enable` enables only the issuer it read, `--force` included. If the issuer is edited or
  recreated between the read and the write, it changes nothing and exits 5.
- **Deleting:** `issuer delete` asks you to type the issuer's name. Without a terminal, it refuses unless `--yes`.
  It deletes only the issuer it read, not one recreated under the same name meanwhile.
- **Waiting:** `disable`, `enable`, `set-keys` and `create --wait` wait until the controller reports on the change
  they made, compared by generation, and report Ready only for status that describes the issuer as it is now, not
  being deleted. If another write undoes
  the change, or the issuer is deleted and recreated, before the controller reports, the command says so and exits 5.
  On a timeout, the change stands: the error says it was written, and what status still describes.

## Output and exit codes

The default output is a table. `-o json` and `-o yaml` print the API objects, the stable contract for scripts.
`delete` prints no object, so it accepts the table or `-o name` only; `version` prints one line; `create --dry-run`
prints YAML, or JSON with `-o json`. Data
goes to standard output, and errors and prompts to standard error.

Tables, `show`, `--watch` lines and errors print text from the API, such as a key ID from the issuer's own server or
a condition's message, with control and invisible formatting characters escaped as in Go (a newline as `\n`), so
none can split a row or add a line. `-o json` and `-o yaml` print it unchanged.

| Code | Name | Meaning |
|---|---|---|
| 0 | OK | success |
| 1 | IAM_ERROR | anything not listed below |
| 2 | IAM_USAGE | invalid flags or arguments, or no project |
| 3 | IAM_FORBIDDEN | not authenticated, or not authorized |
| 4 | IAM_NOT_FOUND | no such issuer, or the control plane doesn't serve the API |
| 5 | IAM_CONFLICT | the name is taken, another enabled issuer has the address, or another write undid the change while waiting |
| 6 | IAM_INVALID | the API refused the issuer |
| 7 | IAM_NOT_READY | after a wait, the controller reports the issuer not Ready, or a key sent wasn't published |
| 8 | IAM_UNAVAILABLE | the API couldn't be reached |
| 9 | IAM_ABORTED | a confirmation was declined, or couldn't be asked |
| 10 | IAM_TIMEOUT | the controller didn't report on a change in time |

## Plugin manifest

datumctl reads the plugin's manifest with:

```bash
bin/milo-iam --plugin-manifest
```

## Tests

```bash
task test   # go vet, then every test with the race detector, as CI runs them
task lint   # golangci-lint; CI uses v2.16
```

## Release

Publish a GitHub release for a semver tag (`vX.Y.Z`). The Release workflow runs goreleaser, which attaches
`milo-iam_<OS>_<arch>` archives for Linux, macOS and Windows on amd64 and arm64, `checksums.txt` and SBOMs to the
release. The binary reports the tag's version in its manifest, `version` and User-Agent. A datumctl plugin catalog
entry names those assets.
