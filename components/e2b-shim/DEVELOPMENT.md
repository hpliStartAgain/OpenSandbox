# Development Guide (Quick)

## Prerequisites

- Go 1.26+

## Build & Run

```bash
make build          # binary at bin/e2b-shim with ldflags version info
./bin/e2b-shim --help
./bin/e2b-shim adapter --config ./e2b-shim.json
./build.sh          # same local build without make
```

## Tests & Lint

```bash
make test           # go vet && go test ./...
make race           # go test -race ./...
go vet ./...
make golint         # golangci-lint (install-golint target included)
```

## Run the Python SDK against envd

From this directory, run the following command with Bash, Git, Go, `sha256sum` and a local Linux Docker engine. Use an amd64 engine for native execution. An arm64 engine needs amd64 emulation for envd.

```bash
./tests/real-envd/run.sh
```

The script fetches [the pinned runtime source](https://github.com/e2b-dev/runtime/tree/f32ee8a2a50052f32e3632ceb451111a98dd5104/packages/envd) and builds envd 0.8.0 for Linux/amd64 with Go 1.26.11. To reuse that build, pass its path as the only argument. The script checks [the SHA-256 digest](tests/real-envd/envd.sha256) before building the image. The test checks it again before starting envd. A different build of the same version will fail this check.

The build needs network access. The [Dockerfile](tests/real-envd/Dockerfile) pins the Python 3.12.16 image by digest. pip checks the [pinned wheel hashes](tests/real-envd/requirements.txt) for the SDK and its dependencies on Linux amd64 and arm64. The test prints the Python and SDK versions and the SHA-256 digest of the requirements file.

The test runs in a disposable container with only loopback networking, no host mounts and no published ports. Keep envd inside this container because it accepts unauthenticated requests before initialization.

The unmodified Python SDK (`e2b==2.62.1`) uses HTTP/1.1 with `retries=0` and `E2B_CONNECTION_RETRIES=0`. Two separate loopback servers check these settings. One returns a retryable `503` and must receive exactly one create request. The other fails TLS negotiation and must see exactly one handshake attempt. Neither probe reaches the adapter.

One sandbox goes through the adapter, native client, initializer and router. The test checks command output, default user, exit codes, text and binary files in the user's home directory, missing files, kill and route revocation. It measures how long the SDK waits for a one-second command timeout. It does not establish when the command stops.

The native lifecycle API runs in memory. The test verifies the simulated deletion and checks that the router denies access while envd is still alive. Fast Sandbox allocation and physical cleanup require separate Gate 1a tests. The shim CLI remains unchanged.

Regular Go tests skip this loop. Once the manual workflow is on the default branch, select **E2B Shim Real envd** in GitHub Actions and run it on a reviewed ref that contains the workflow and test.

## Build the Gate 1a lab binary

The [loopback lab command](tests/gate1a) runs the adapter and router in a single process for a controlled Fast Sandbox test. Build it separately from the health-only CLI. From the module directory on the Linux/amd64 test host, use a new private output directory.

```bash
umask 077
out="$(mktemp -d)"
go build -trimpath -o "$out/e2b-lab" ./tests/gate1a
sha256sum "$out/e2b-lab"
```

Supply the absolute path and digest as `shim_binary` and `shim_sha256` to the experimental Gate 1a verifier. Set `process_mode` to `serve` and give `listen_ports` distinct unprivileged `adapter` and `router` ports. Use a native API at `http://127.0.0.1:<port>/v1` or its HTTPS equivalent and a dedicated, trusted test host. The verifier supplies both listener addresses and a temporary configuration. It passes through the operator's `E10_NATIVE_API_KEY` and generates `E10_ADAPTER_KEY` and `E10_HMAC_KEY` for this run. Keep the native key in the trusted process environment and out of arguments, logs and the configuration file. The command accepts only `serve --config FILE --listen 127.0.0.1:PORT --router-listen 127.0.0.1:PORT`. It has no public listener, built-in TLS or cluster provisioning.

The lab exits with code 0 on a clean stop. Failures use fixed messages and exit codes. Code 1 indicates a service failure, 2 invalid arguments, 3 invalid configuration, 4 a listener bind failure and 5 a handler setup failure. Code 6 means shutdown exceeded the three-second drain interval and the server forced connections closed. Stopping the program leaves sandbox cleanup to the verifier or lab operator.

Both listeners share a router admission controller. Restarting the command restarts both roles and discards in-memory state. The health endpoint checks liveness only. Record server-side revocation and SDK stream completion separately. Even when the router closes a connection before native deletion, the SDK can finish processing the stream after `kill()` returns. Keep the native API and the gateway to envd isolated from untrusted clients, and use a separately verified TLS endpoint for TLS checks. A successful local test provides no evidence of VM readiness or physical reclamation.

### Cold-start readiness candidate

This experimental Gate 1a entry point sets the adapter's post-allocation `ReadinessTimeout` to 165 seconds. Native allocation retains its own timeout and server wait settings. The package default remains 30 seconds. Initialization and route admission share the post-allocation deadline, and an earlier caller deadline still wins. This change adds no mutation retry and does not change sandbox lifetime.

For a later isolated KVM run, record a new shim revision and binary digest and use a separately configured unmodified `e2b==2.62.1` client with `request_timeout=190` for the cold first create, HTTP/1.1, `retries=0` and `E2B_CONNECTION_RETRIES=0`. Keep the first SDK allocation's explicit `timeout=300`. The independent default-lifetime case omits this argument. The SDK request budget, native allocation duration, post-allocation readiness and remaining sandbox lifetime must be measured separately. The two phases can exhaust the client budget even when each phase remains within its own limit.

Pair the candidate with a reviewed verifier that explicitly sets that client request budget, and retain the original native server, runtime and template pins unless a separate candidate records their changes. This local candidate has no KVM result and does not change the verdicts of run `52074261727` or any other recorded run. Offline tests inspect the effective initialization and admission deadlines without waiting for them to expire. They compare the experimental constructor against the standalone package default and check a shorter caller deadline, one native create submission and the unchanged 300-second native lifetime.

## Dependencies

The scaffold uses only the standard library because it serves a single liveness route. When the E2B routes land, prefer maintained community packages over hand-rolled equivalents, and justify each new dependency in its PR:

- Routing: `net/http.ServeMux` while it is enough; otherwise a maintained router such as `chi`, or `gin`, which `execd` already uses.
- Request validation for the pinned SDK models: `go-playground/validator` or an equivalent, not hand-written field checks.
- envd passthrough in `router`: `httputil.ReverseProxy`, as in `ingress`, so streaming responses keep working. envd has no WebSocket route, and the router does not forward upgrades.
- Error envelopes and middleware: existing packages where they fit, with tests against the error shapes of the pinned SDK.
