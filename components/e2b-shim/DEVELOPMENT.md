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

Gate 1b remains unvalidated. Omitted or empty `info_profile_path` (`E2B_SHIM_INFO_PROFILE_PATH`) retains the existing authenticated `501` and adds no creation writes. An enabled profile requires a separate `info_evidence_key` SecretRef and `info_evidence_key_version`; their overrides are `E2B_SHIM_INFO_EVIDENCE_KEY` / `_FILE` and `E2B_SHIM_INFO_EVIDENCE_KEY_VERSION`. The evidence key must have at least 32 bytes and differ from the adapter, native and token keys. There is no fallback to the token HMAC root. The experimental round-1 capsules must be reissued with the dedicated key while this capability is disabled; this is not automatic key rotation or session repair.

`InfoProfile` in `pkg/adapter/info_evidence.go` retains operator-approved immutable revisions: template UID/generation/artifact digest, measured machine/block capacity, actual envd binary/version evidence and receipt hashes. These are reviewed historical measurements, not resource defaults or fresh guest measurements. Automatic provisioning additionally requires `template_created_at`, `manifest_ref`, `source_image_uri` (digest-pinned OCI source) and `template_format` (`native` or `overlaybd`). The operator must have verified that this exact native mapping describes the measured immutable artifact. The native S3 manifest name contains a digest prefix, not a freshly verified full manifest hash. Mutable mappings/stores are outside this profile. A missing or partial identity cannot be replaced by a trust boolean; an old manual-only profile creates no automatic metadata writes.

For a complete approved binding, ordinary compat create authenticates existing native `GET /templates/{id}` before allocation and checks exact ID, creation time, source, format, Succeeded phase and manifest reference. The first authoritative Running sandbox GET before private initialization anchors native ID, CR creation time, Ready transition, scope/revision and actual `image.uri`. The native POST timestamp is a separate request clock and is never used as this identity. After actual initialization, every identity field must still equal that anchor and template identity is checked again. Native format uses its template ID as image; overlaybd uses the immutable OCI manifest reference. The actual envd version comes from `EnvdInitResult`, never from the configured expectation. Resource fields reuse the approved artifact's measurements. Current template resource declarations are not reported as measured capacity. No Kubernetes API, new management endpoint, sidecar or database is introduced.

Only this verified create path signs a complete capsule, performs one existing native metadata PATCH, and reads it back before opening admission/returning `201`. The signed record labels its source `approved-native-template-v1`, omits the unavailable current Sandbox UID, and binds the observed native image, native ID/creation time, original revision, Ready transition and actual initialization observation. Its initialization hash identifies the canonical non-secret observation in the capsule. It does not masquerade as an external per-instance measurement receipt. The capsule has a real consumer: subsequent info. Two ordinary creates of the same approved revision require no per-instance signing or PATCH by an operator.

Failed pre-allocation identity checks return `503 info_template_unverified` with no allocation. A missing/mismatched post-init source or failed persistence returns `503 info_evidence_persist_failed`, `Should-Retry: false`, and invokes the existing failed-create cleanup. A lost PATCH reply is accepted only when a bounded read-only observation sees the exact complete capsule on the anchored instance. Old cache entries containing no capsule may be retried; partial/wrong evidence or changed identity fails immediately. The approved template is checked again after successful capsule observation. PATCH is never replayed. Template preflight has a ten-second budget; post-init persistence has at most ten seconds, capped by the handler readiness budget. This adds no change to pause/connect, initializer protocol, admission implementations or native mutation retry policy.

Successful info performs native GET, verifies ownership/evidence/admission, resolves the instance endpoint, probes authenticated `GET /metrics` and rejection without its token, then rechecks native state/evidence/expiry/admission. Existing objects use their signed original revision; info never looks up a changed/deleted current template. Optional alias/token/network/lifecycle/pause-mode/volume fields are omitted instead of null or guesses. User metadata excludes all reserved fields. Native `Pending`, `Pausing` and `Resuming` return `409` on either read; unknown/failed/indeterminate states return `503`, and foreign/absent/terminated objects return `404`.

Paused info remains `501`: native GET does not expose current UID/reset/incarnation/checkpoint lineage for this profile, and info does not wake the guest. Ready timestamps are conservative invalidation checks, not an incarnation ID or administrator fence. The two template reads are observations under the explicitly trusted immutable-mapping scope; they do not fence concurrent native administration or prove arbitrary ABA replacement histories. A platform unable to protect the approved mapping/store must leave the automatic profile disabled. Normal administrators are not assumed to forge all history; ordinary source mismatches and lost token authentication fail closed. Memory admission remains closed after restart until separately authorized reconciliation; info does not reopen it.

The optional offline signer remains available for already verified exceptional evidence. It now reads a minimal evidence-only config containing `info_profile_path`, `native_api_url`, `adapter_id`, `hmac_key_version` (identifier only), `info_evidence_key_version`, `info_evidence_key` and `templates`. Control/token credential fields are rejected and their environment variables are never queried. The existing receipt SHA-256 checks establish retained-byte identity, not measurement truth. Automatic creates do not invoke this command or require per-instance private receipt files.

```bash
go build -o /tmp/info-evidence ./cmd/info-evidence
/tmp/info-evidence --config /protected/evidence-signer.json \
  --evidence /reviewed/instance-evidence.json \
  --capacity-receipt /reviewed/capacity-receipt.json \
  --build-receipt /reviewed/build-receipt.json \
  --init-receipt /reviewed/init-receipt.json > /reviewed/info-metadata.patch.json
```

The signer has no network calls and never applies the patch. Applying exceptional evidence remains a separately authorized native write. No secret is placed in metadata. Capsule bounds are validated when loading a profile, and evidence uses at most 48 label-safe chunks plus count/signature. Local fake-wire and offline validation do not establish real native/KVM, full SDK, restart or Gate 1b acceptance.

## E16 bounded list candidate (R2)

Default behavior remains disabled (`501`). The candidate composes with E14 round-2 automatic create evidence. Enabling list requires E14 `info_profile_path` / dedicated evidence authority and E16 `list_readiness_path`; ordinary creates provision their own verified capsules through E14. Historical manual receipts remain subject to E14 validation. Paused entries still fail explicitly because current native REST cannot prove incarnation continuity. List does not alter native/server/SDK contracts, allocate instances, sign evidence or mutate metadata.

The native pin is `48b0ead2a0d2648ba22c877383e95a00c0b3648a`. The existing readiness receipt schema remains `e16-native-list-readiness-v1`: bind the exact configured native URL, adapter ID and native commit, with actual `observed_at`, future `valid_until` (at most five minutes after observation) and `crd_ready: true`. The external operator must observe CRD Established, current deployment image/readiness and authenticated native reads; the adapter does not gain cluster permissions. Receipt validity is a bounded external assertion, not a live or linearizable CRD guarantee.

The absolute readiness path must be canonical and contain no symlink. Every ancestor must be a directory owned by root or the process effective UID and not writable by group/others. The regular receipt file must have the same allowed owner, mode 0400 or 0600 and one link. Directory handles anchor traversal; lstat/open/stat identity checks and final no-follow/nonblocking open reject path replacement and unsafe file kinds. Linux and macOS support this check; other OS profiles fail closed. A shared `/tmp` ancestor is intentionally unsupported, even for a private child directory. Store the receipt under a protected deployment directory. The trusted owner/root can still update approved inputs; this is not protection against that administrator. Read and validate the receipt before enumeration and immediately before responding.

Each SDK page performs one native REST list with only fixed adapter-ID equality, `page=1&pageSize=200`. Missing/inconsistent pagination, foreign rows, duplicates, more than 200 entries or any extra native page returns 503; offset pages are never traversed. Validate ownership and the entire owning range before SDK filters. Failed/Unknown/transitional states and invalid facts fail the whole request; confirmed Terminated entries are omitted, while Paused explicitly fails. Every Running row, including hidden or already consumed rows, reuses E14 facts, admission, authenticated readiness and native reconciliation. No envd token is returned in list output.

Supported filters remain state, metadata AND, inclusive startedAfter, canonical template ID, asc/desc order and limit 1–200 (default 100); configured aliases remain explicitly unsupported. Normalize filters and sort `(startedAt, sandboxID)` before SDK paging. A successful nonfinal page carries `x-next-token`; the normal unmodified SDK paginator sends it on its next request.

The cursor is stateless and contains only version, normalized query digest, owning-collection digest, offset and a fixed one-minute expiry. Its HMAC key has a separate purpose domain and binds configured native URL, adapter ID, token-key version and authenticated API identity. Changed scope/key/query/order/limit, malformed/tampered/expired cursor returns 400 before native calls. Every continuation re-enumerates the same bounded native range and rechecks all health/evidence; a changed owning collection returns `503 list_collection_changed`, requiring restart. Expiry is never renewed by continuation. Replaying a still-valid cursor on an unchanged range returns the same page. There is no cursor database, inventory or cached snapshot.

The collection digest detects observed membership/state/metadata/expiry changes between pages; it does not prove strict real-time completeness or prevent an unobserved change/ABA. One native response and subsequent probes are observations at different times. Earlier successful pages cannot be revoked when a later page fails, and clients must discard an incomplete traversal. Neither a matching digest nor a valid receipt establishes a native snapshot or administrator fence.

Cost is explicit: each page has one native list, then at most 200 Running projections. Each projection makes two admission checks, one endpoint GET, one sandbox GET and two envd metrics GETs (authenticated and unauthenticated). Admission implementations can add their own bounded native reads; existing read retry budgets apply except to the single non-retried native list. A ten-second total context bounds a page; deadline exhaustion returns failure, never partial success. `limit=1` can produce 200 SDK pages and up to 40,000 item projections for a stable 200-item range; no expensive work is hidden behind the cursor. Filters and limits do not lower owning-range health coverage.

Local verification uses unmodified `e2b==2.62.1`: two ordinary automatic creates and info calls, limit=1 over two distinct pages, filters, collection change, consumed-item failure, query/scope/tamper/expiry rejection, protected-path boundaries and default regressions. Info/List share the exact E15 authenticated probe implementation. Frozen E14/E15/E16 and shared-admission composition is tested separately; real R2 KVM execution and administrator races remain NOT_RUN. R1 field receipts apply only to R1's manual-evidence/no-cursor behavior.


### E16 R3 list admission

Each normally constructed handler has one nonblocking in-flight list slot. After authentication and the default-off check, an overlapping list returns `503 list_busy` before query processing, readiness-file reads, native calls or envd probes. A deferred release covers success, validation errors, backend/readiness failures, cancellation and panic. This is per handler; multiple processes/handlers are independent. It does not queue requests or alter other lifecycle operations. Whole-scope state/evidence checks and signed fixed-expiry cursor convergence from R2 remain intact. See the component README for the optional readiness path/environment override and explicit per-page cost.
