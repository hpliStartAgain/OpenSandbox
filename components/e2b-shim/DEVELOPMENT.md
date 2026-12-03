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

## Dependencies

The component currently uses only the standard library. The router uses `httputil.ReverseProxy` and Go `http.Protocols` for HTTP/1.1 and h2c. For future work, prefer maintained community packages over hand-rolled equivalents, and justify each new dependency in its PR:

- Routing: `net/http.ServeMux` while it is enough; otherwise a maintained router such as `chi`, or `gin`, which `execd` already uses.
- Request validation for the pinned SDK models: `go-playground/validator` or an equivalent, not hand-written field checks.
- envd passthrough in `router`: `httputil.ReverseProxy`, as in `ingress`, so streaming responses and WebSocket upgrades keep working.
- Error envelopes and middleware: existing packages where they fit, with tests against the error shapes of the pinned SDK.

## Local SDK lifecycle devstack

The devstack starts the adapter, router and fake native backend on loopback ports. Each sandbox gets its own fakeenvd authentication state. The fixture supports local SDK create and delete calls. It reads its configuration from in-memory test data and discards the data on exit. Command execution and file operations require real envd.

From this component directory, build a separate development binary and create an isolated Python environment:

```bash
GOTOOLCHAIN=go1.26.11 go build -o /tmp/e2b-devstack ./cmd/devstack
uv venv /tmp/e2b-devstack-venv
uv pip install --python /tmp/e2b-devstack-venv/bin/python 'e2b==2.62.1'
```

Run the example with `/tmp/e2b-devstack-venv/bin/python`. The command writes one JSON line with the local adapter's `api_url` (including `/compat/e2b`), the local router's `router_url`, a public test `api_key` and a `template`. Pass both URLs so the SDK sends lifecycle requests to the adapter and envd requests to the local router. The example disables connection and control-plane retries to make each attempt observable.

```python
import json
import os
import signal
import subprocess

os.environ["E2B_CONNECTION_RETRIES"] = "0"
from e2b import Sandbox

process = subprocess.Popen(["/tmp/e2b-devstack"], stdout=subprocess.PIPE, text=True)
try:
    fixture = json.loads(process.stdout.readline())
    sandbox = Sandbox.create(
        template=fixture["template"],
        api_url=fixture["api_url"],
        sandbox_url=fixture["router_url"],
        api_key=fixture["api_key"],
        retries=0,
        timeout=60,
    )
    print("Created", sandbox.sandbox_id)
    print("Deleted", sandbox.kill())
finally:
    process.send_signal(signal.SIGTERM)
    process.wait(timeout=15)
```

Any process on the same machine can reach these test listeners. Use only synthetic credentials and data. SIGINT or SIGTERM stops the stack.

## Isolated real-envd SDK loop

`tests/real-envd/run.py` builds the development shim and a disposable Docker image with unmodified `e2b==2.62.1`. Dependency preparation uses the build network; execution uses `--network=none`, no mounts, no published ports, `Privileged=false`, and `no-new-privileges`. It needs Docker, Python 3 and Go 1.26.11 on the host. It does not start envd on the host.

Supply the Linux/amd64 envd built from the clean `e2b-dev/runtime` source commit `f32ee8a2a50052f32e3632ceb451111a98dd5104` (release `2026.30`, runtime version `0.8.0`, commit identifier `f32ee8a`). Both launcher and devstack require SHA-256 `2d4afdd91fee4fbb5c2de528e7d3488fd3ad33a89fc85f32feda98a06459c5a5`. This is a source-built development artifact, not the separately published envd 0.8.0 release binary. Build the pinned binary in a fresh checkout outside the OpenSandbox repository. The linker flags record the source commit and reproduce the digest checked by the launcher.

```bash
git clone --depth 1 --branch 2026.30 https://github.com/e2b-dev/runtime.git runtime-2026.30
(
  set -eu
  cd runtime-2026.30/packages/envd
  test "$(git rev-parse HEAD)" = f32ee8a2a50052f32e3632ceb451111a98dd5104
  GOTOOLCHAIN=go1.26.11 GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -mod=readonly -trimpath -buildvcs=false \
      -ldflags '-X=main.commitSHA=f32ee8a -s -w -buildid=' -o ../../../envd.f32ee8a2 .
)
```

From the OpenSandbox component directory, pass the path to the resulting binary:

```bash
python3 tests/real-envd/run.py \
  --envd /absolute/path/to/envd.f32ee8a2 \
  --work-dir /absolute/path/to/disposable-build-directory
```

The launcher copies inputs into the build directory, records the inspected container identity and isolation settings, and removes the container and temporary image on success, failure or interruption. Build directories retain the fixture inputs. Capture the launcher output to keep the build and test logs. Build, SDK and Docker operations have timeouts. Only synthetic identities and data are used. The fixed SDK sends `api_url` to the adapter and `sandbox_url` to the router, with HTTP/1.1 selected and both retry layers disabled.

The container runs envd with `-isnotfc -no-cgroups`. Upstream envd requires root to switch command credentials and manage file ownership. The container drops all capabilities, then adds only `SETUID`, `SETGID`, `DAC_OVERRIDE` and `CHOWN`; commands and files use the dedicated `user` account under `/home/user`. No privileged container or Docker socket is needed. The daemon's all-interface listener is checked against a Linux Docker container with only a loopback interface before execution. Do not use `devstack --real-envd` outside the launcher or weaken these isolation settings. Each daemon admits only one native allocation, including after deletion, and has a 120-second lifetime. The default devstack remains a fake backend.

The synthetic exercise checks create, stdout/stderr, zero and nonzero exit codes, the SDK’s command deadline exception, text and binary write/read, overwrite, missing files, kill, route denial after kill, and a second allocation returning HTTP 409 with `lifecycle_conflict`. Local execution passed on a Colima Linux/aarch64 VM, with an arm64 shim and Python image running the Linux/amd64 envd binary. This does not validate native amd64 hardware, KVM, Firecracker, Fast Sandbox, production native lifecycle behavior or the official release binary. After kill, this fixture currently returns router HTTP 503 to file requests; denial is observed, but the error mapping remains a separate production-shim review item. The fake native backend retains the terminated sandbox record. Container teardown terminates envd.

When the one-second command deadline elapsed, the SDK raised `TimeoutException`. In a separate run of this fixture, the five-second sleep process was still present two seconds after the exception. Callers cannot infer process-tree termination from the SDK exception.

### Manual GitHub Actions run

The `E2B Shim Real envd (Manual)` workflow (`.github/workflows/e2b-shim-real-envd.yml`) runs the same launcher on a GitHub-hosted Ubuntu 24.04 x86-64 runner with Go 1.26.11. It fetches the fixed runtime source commit, builds with the flags above and verifies the fixed SHA-256 before the isolated SDK loop. It needs public dependency downloads and Docker, uses only synthetic data, and requires no deployment credentials or cluster. Dependency preparation has network access; the test container has none.

Once the workflow is registered on the repository's default branch, open **Actions → E2B Shim Real envd (Manual) → Run workflow** and select a branch containing this workflow file, the reviewed shim and the launcher. A feature-branch-only workflow may not appear in the Actions UI until registration; do not add automatic triggers to work around this. There are no inputs, scheduled runs, push triggers or pull-request triggers. Inspect the build and SDK steps and download `e2b-real-envd-evidence` for `build.log` and `sdk-loop.log` (retained for seven days, including available failure logs). A successful run validates this development fixture on Linux/amd64; it does not validate KVM, Firecracker, Fast Sandbox or a real native lifecycle backend.

## Experimental signed instance info candidate

Gate 1b remains unvalidated. Info is disabled by default: omitted or empty `info_profile_path` (environment override `E2B_SHIM_INFO_PROFILE_PATH`) retains the existing authenticated `501`. The constructor loads the profile for every embedding mode, including a separately integrated shared-admission mode; no create, pause, connect or admission implementation is changed.

An explicitly provisioned running instance can return the pinned `SandboxDetail` through `GET /sandboxes/{id}`. This requires both an operator-approved immutable revision profile and a signed per-instance evidence capsule in native metadata. `InfoProfile` and `InfoEvidence` in `pkg/adapter/info_evidence.go` define the offline input schemas. There are no built-in capacity, template, build or envd values. Retain old revisions when changing aliases. Missing evidence returns `501`; tampering, inconsistent facts, unknown/failed state, missing expiry and failed authentication return `503`. Foreign/absent/terminated objects return `404`; pausing/resuming and closed admission return `409`. Native `Pending` is indeterminate because the current projection can lose raw unknown states.

The capsule binds the native API scope, adapter/key identity, native ID, creation time, observed Ready transition, original mapping revision, template UID/generation/artifact digest, measured block capacity, machine tuple and actual initialized envd version/binary evidence. The signature establishes issuer and integrity, not the truth of the supplied measurements. A trusted evidence issuer must verify the retained receipts and their binding to this instance before signing; the tool checks their SHA-256 identities. Configuration expectations and a measurement of a different instance are insufficient. A new profile must never overwrite an existing revision's tuple.

Build the offline signer with `go build -o /tmp/info-evidence ./cmd/info-evidence`. It reads the normal protected configuration and emits a native metadata PATCH candidate to stdout:

```bash
/tmp/info-evidence --config /protected/shim.json \
  --evidence /reviewed/instance-evidence.json \
  --capacity-receipt /reviewed/capacity-receipt.json \
  --build-receipt /reviewed/build-receipt.json \
  --init-receipt /reviewed/init-receipt.json > /reviewed/info-metadata.patch.json
```

The tool has no network calls. Review the exact target and evidence before a separately authorized application through the existing native metadata PATCH API. It does not collect measurements or retrofit create with automatic signing. The protected key is the existing HMAC key, with a distinct signature domain; no secret is written in the patch. The capsule uses at most 48 label-safe chunks plus count/signature, stripping all reserved fields from user-visible metadata.

Every successful info performs native GET, checks ownership/evidence/admission, resolves the instance endpoint, verifies authenticated `GET /metrics` succeeds and the same request without the token returns `401`, then rechecks native state/evidence/expiry and admission. It never calls `/init`, renew, pause, resume, create, delete or admission Open. The envd version comes from the signed actual initialization evidence; metrics supplies no version. Optional alias/token/network/lifecycle/pause-mode/volume fields are omitted instead of sending null or guessed defaults. An empty domain is omitted.

Paused info remains `501`: current native GET does not expose current UID, reset/incarnation lineage or checkpoint-bound evidence; a historical signed capsule does not prove those facts while the guest cannot be probed. Changed Ready timestamps conservatively invalidate a capsule, but timestamps are not an incarnation ID or a fence. Ordinary resets that lose token authentication fail closed. Arbitrary administration that restores old metadata and explicitly reinitializes a replacement with the same disclosed SDK token is not distinguishable with the current REST response; this combination must remain disabled wherever that history is allowed. Supporting it requires an authoritative current runtime incarnation/reset identity bound to the evidence, not a trust boolean or a current same-name template lookup. Restarted in-memory admission remains closed until authorized reconciliation; info does not reopen it. Concurrent observations are not an atomic snapshot or an administrator fence.
