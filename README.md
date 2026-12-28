# identity

Identity tooling for [Milo](https://github.com/milo-os/milo) and Datum Cloud. Today it holds the `iam` plugin for
`datumctl`, which manages a project's workload identity issuers: the token issuers its workloads already have, such as a
Kubernetes cluster, a CI platform or an identity provider. Registering an issuer lets Datum verify the tokens it
signs. What those tokens may do is granted separately, by the services that accept them.

## The `datumctl iam` plugin

```bash
# Register a Kubernetes cluster's token issuer, its public keys pasted in, and wait until it is Ready
datumctl iam issuer create build-cluster --issuer-url https://oidc.build.example.com \
  --keys-file cluster-keys.json --wait

# See where it stands, and what to do next
datumctl iam issuer show build-cluster
```

Commands act on datumctl's active project, or the one chosen with `--project`. The plugin talks to the
`iam.miloapis.com/v1alpha1` API (`WorkloadIdentityIssuer`), so the project's control plane must serve that kind.

The commands, how the plugin reaches the API, its output and exit codes, and its safety checks are in
[the plugin's README](https://github.com/milo-os/identity/blob/main/cmd/milo-iam/README.md).

## Install

Look for `iam` in Milo's plugin catalog:

```bash
datumctl plugin index add milo-os milo-os/cli-plugins   # the first time; it asks if you trust the catalog
datumctl plugin index update milo-os                    # after that, to see what's new
datumctl plugin search iam
```

If it's listed there, install it:

```bash
datumctl plugin install milo-os/iam
```

If it isn't, or to try a change, build it (below) from a checkout of this repository. A release archive doesn't hold the
source.

- **With datumctl:** put `milo-iam` on your `PATH`. datumctl runs a plugin found on `PATH` once you have trusted it, and
  says how the first time.
- **Without datumctl:** run `bin/milo-iam` directly with `--kubeconfig` and `--project`, to reach a control plane you
  have a kubeconfig for.

## Develop

```bash
task plugin:build   # builds bin/milo-iam
task test           # go vet, then every test with the race detector
task lint           # golangci-lint; CI uses v2.16
task notice         # regenerates NOTICE; CI fails when a dependency change leaves it out of date
```

CI runs on pull requests and on pushes to `main`. Publishing a GitHub release builds the binaries for Linux, macOS and
Windows (see the plugin's README, "Release").

## License

Apache License 2.0; see [`LICENSE`](LICENSE). The licenses of the modules built into the plugin are in
[`NOTICE`](NOTICE).
