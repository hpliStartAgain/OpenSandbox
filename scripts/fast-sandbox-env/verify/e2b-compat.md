# Run the experimental E2B Gate 1a checks

Run these checks in an isolated Linux/amd64 KVM lab with a READY envd-only template and a reviewed shim binary. The runner does not provision infrastructure, install software, issue certificates or change product behavior. It uses the unmodified `e2b==2.62.1` SDK with HTTP/1.1, `retries=0` and `E2B_CONNECTION_RETRIES=0`.

## Inputs and execution

> **Experimental binary required.** The CLI in this checkout exposes health checks without mounting the E2B lifecycle handler and router. Supply a separately reviewed shim that serves both endpoints. Record its exact revision and binary digest. A successful health check alone cannot establish SDK compatibility.

Use a dedicated, exclusively owned lab with native API access on loopback, Kubernetes read access to a dedicated `kind-*` context and Docker permission to execute fixed read-only observation commands inside the explicitly listed kind node containers. The runner creates/deletes only run-correlated test sandboxes through lifecycle APIs. Supply `E10_NATIVE_API_KEY` through the credential broker's process environment; keep credentials out of JSON, arguments, receipts and shell tracing. Prepare the Python environment and binary separately from a reviewed dependency set.

Prepare a clean virtual environment from a reviewed wheel lock with exact Python and dependency versions. The runner uses isolated Python mode, checks the SDK import location and hashes its installed source files against the official e2b 2.62.1 wheel (SHA-256 `67f43430ae8ba323e3196a46a53a332dec08172ecd2c12d6dd4b64700dfc77df`). Keep the Python and transitive wheel hashes and offline install receipts for independent verification. The installed package inventory alone cannot verify their origin.

Run the check on Linux/amd64. A replay on a different platform cannot verify the installation. For dependency evidence, supply both `wheelhouse_manifest` and `install_receipt` as absolute paths in the spec. The manifest is a JSON lock containing `python` (exact patch version), `platform` (`linux-x86_64`), `sdk` (`2.62.1`) and `wheels`. Each wheel entry contains `filename`, `name`, `version` and lowercase `sha256`. Use a dedicated virtual environment and save the version 1 JSON report from the offline `pip install --report` that installed the complete lock in one operation. Retain the original installer logs privately. The runner compares each reported wheel and the installed distribution set with the lock, checks pip and Python versions, and records both input digests. Pip itself is the installer and is recorded separately. Review the source of the manifest and report independently. Omitting both inputs records `operator_supplied_unverified`. A partial pair or mismatch fails before allocation.

For a direct run, replace the paths and version placeholders in the example below. An automated installer that attaches its own dependency receipts must start with both receipt fields omitted. Unknown top-level fields fail preflight. Limit each JSON input to 1 MiB and use unique keys in every object. The runner computes each JSON digest from the bytes it parses. Keep the original files for review. Use the native server directly on loopback. Endpoint URLs must contain no whitespace, control characters, credentials, query or fragment. Allow at most one trailing slash. Its HTTP Date header must reflect the server clock. Synchronize the runner, native server and router clocks before testing.

```json
{
  "native_url": "http://127.0.0.1:18080/v1",
  "wheelhouse_manifest": "/absolute/path/reviewed-wheel-manifest.json",
  "install_receipt": "/absolute/path/offline-pip-install-report.json",
  "shim_binary": "/absolute/path/e2b-shim",
  "shim_sha256": "replace-with-64-lowercase-hex-characters",
  "native_template_id": "actual-template-id",
  "timeout_max_seconds": 3600,
  "native_timeout_receipt": "/absolute/path/native-timeout-configuration.json",
  "default_user": "ubuntu",
  "context": "kind-isolated-lab",
  "namespace": "opensandbox-dataplane",
  "runtime_nodes": ["isolated-lab-control-plane"],
  "process_mode": "separate",
  "compat_prefix": "/compat/e2b/",
  "listen_ports": {"adapter": 18084, "router": 18085},
  "cache_state": "hot",
  "cache_receipt": "/absolute/path/cache-observation.json",
  "version_receipt": "/absolute/path/version-observation.json",
  "audit_files": ["/absolute/path/nonsecret-network-config.yaml"],
  "versions": {
    "opensandbox_commit": "replace-with-40-lowercase-hex-characters",
    "native_server_commit": "replace-with-40-lowercase-hex-characters",
    "fast_sandbox_commit": "replace-with-40-lowercase-hex-characters",
    "envd_commit": "f32ee8a2a50052f32e3632ceb451111a98dd5104",
    "envd_version": "0.8.0",
    "envd_sha256": "replace-with-64-lowercase-hex-characters",
    "template_digest": "replace-with-64-lowercase-hex-characters",
    "host_kernel": "actual-host-kernel",
    "firecracker_version": "actual-firecracker-version"
  }
}
```

Set `timeout_max_seconds` to the selected shim profile ceiling. Supply a sanitized JSON projection of the mounted native configuration for the tested deployment in `native_timeout_receipt`. Include `server_sha`, the absolute `config_mount` path and `server.max_sandbox_timeout_seconds` with `present` and `value_seconds`. An absent setting on the pinned prototype uses `false` and `null` and leaves the native ceiling unset. An explicit native limit must cover both the 300-second default and the chosen profile ceiling. Preflight records both limits and the receipt digest. The runner omits both `timeout_default_seconds` and `timeout_min_seconds` from generated shim config, preserving product defaults 300 and 60. Raw create omits the timeout field; SDK create omits the keyword argument. Native `expiresAt - createdAt` must be 300 seconds, within one second of timestamp precision. Separate explicit-60 cases and raw/SDK invalid-value cases check rejection without clamping. Raw null, boolean, integral float, fractional float and string checks do not establish how the SDK serializes those inputs; `sdk-null-type-errors` remains `NOT_RUN`.

Run with a new output directory:

```bash
E2B_COMPAT_VERIFY=1 E10_PYTHON=/absolute/path/venv/bin/python \
  ./scripts/fast-sandbox-env/integration-env.sh verify-e2b-compat \
  --spec /absolute/path/run.json --output /absolute/path/new-evidence
```

Without opt-in, the entrypoint exits 2 before reading the spec, importing the SDK or contacting services. The test sequence has a 900-second deadline. Operator cleanup and external receipt collection then share a separate 180-second deadline. Each request, process stop and observation loop also has a timeout. The runner records the spec digest, fixed check reasons, failing phase and listener startup observations. Keep the local report private because it includes paths and resource IDs. The runner discards process output and exception text that could contain credentials. A setup or teardown error sets `runner_failure` and fails the run independently of the 95 case statuses. A summary exporter must reject any result it cannot represent. Mutation requests are never automatically replayed. Repeated kill is a separately named contract check; repeated GETs observe convergence.

## Trusted TLS and process topology

To run T3, add `tls` with exactly `api_url`, `sandbox_url` and `ca_file`:

```json
{
  "tls": {
    "api_url": "https://lab.example.test:18443/compat/e2b/",
    "sandbox_url": "https://lab.example.test:18444",
    "ca_file": "/absolute/path/operator-provided-public-ca.pem"
  }
}
```

The operator supplies both trusted TLS listeners and DNS, forwards their HTTP traffic to the configured loopback adapter/router ports and records the endpoint identity and forwarding configuration independently. The runner neither issues a CA nor starts a TLS proxy. It sets `SSL_CERT_FILE` before importing the SDK, uses normal SDK URL inputs and never disables certificate validation or patches a transport. Both HTTPS endpoints must have valid certificates for their actual host names. The CA file must contain public certificates only. Missing TLS leaves all T3 SDK command/file cases `NOT_RUN`; loopback HTTP functionality cannot satisfy T3. A supplied TLS endpoint that fails normal SDK access is a failure.

`process_mode=separate` starts adapter and router as different processes; restarting the adapter leaves the router process alive. `process_mode=serve` requires a separately reviewed binary supporting `serve --listen ... --router-listen ...`, fixed distinct `listen_ports`, and restarts both listeners together. Both listeners must pass their health checks before any allocation. The result records the mode and binary hash. Never combine evidence from these modes.

## Independent cases and resource release

The first allocation request is `Sandbox.create` from the pinned SDK. The runner measures that call separately and immediately runs a command to check stdout, stderr, exit status and the effective user. It then verifies the native identity and live runtime, writes and reads a file in a private directory owned by that user, calls SDK kill and waits for native, CR, Firecracker and runtime directory removal. The `first-sdk-loop` record identifies the last step attempted, including when create fails. A failed create is never retried. Later cases use independent allocations.

The first loop also runs over loopback HTTP when TLS inputs are absent. Its result stays separate from the T3 cases, which require trusted TLS. The TLS checks and adapter restart use a separate instance.

### Experimental cold first-create request budget

This separate candidate sets `request_timeout=190` only on the first SDK create when `cache_state=cold`. The first warm create and all subsequent SDK creates keep `request_timeout=60`. The first allocation still explicitly requests `timeout=300`, and both retry settings remain zero. Pair this version with the separately reviewed 165-second post-allocation lab readiness candidate for a future pinned run. Native server waits and mutation behavior are unchanged. This candidate has no KVM result and cannot revise any recorded run's verdict.

The private `first-sdk-loop` details record `sdk_request_timeout_s`, `requested_lifetime_s` and `create_elapsed_s` separately. Successful SDK return immediately captures `create_returned_wall_s` and `create_returned_monotonic_s`, before ID bookkeeping or the first command. The recorder retains these clocks even if returned-ID validation then fails, preserving that failure and marking the later sample unavailable. The elapsed duration ends at the captured monotonic time. The first command still runs before any native readiness or lifetime probe. An SDK call that raises before returning has no return timestamps.

After the first command, the existing native interval GET also reads that response's HTTP `Date` header. It adds no request. The native UTC Date places server time during this GET in the one-second bucket from `stamp` through `stamp + 1`. The lower remaining-lifetime bound subtracts the bucket's upper endpoint from `expiresAt` and adds the monotonic interval from SDK return to GET send. The upper bound subtracts the bucket's lower endpoint and adds the monotonic interval from return to GET receive. Runner wall time is used only for health checks. `remaining_lifetime_at_create_return_lower_s` is rounded downward and `remaining_lifetime_at_create_return_upper_s` upward to milliseconds. `native_clock_sample_after_create_s` reports how much later the native sample completed. These estimates assume the server Date and expiration use the same clock, the Date is generated during the measured GET, and server elapsed time tracks the runner's monotonic elapsed time without a server clock step over this interval. One-second Date precision widens the bounds. Samples require a round trip at most 250 ms, both health-check offset bounds within ±1.25 seconds, and runner wall/monotonic elapsed agreement within 50 ms between return and sample. An allowed runner wall adjustment does not change the monotonic lifetime bounds. The health checks cannot prove the server-clock assumptions.

Unavailable estimates keep both lifetime bounds `null`. `remaining_lifetime_estimate_reason` is one of `create_not_returned`, `post_command_native_observation_not_reached`, `native_observation_unavailable`, `native_date_unavailable`, `native_clock_unreliable`, `expiration_unusable` or `estimated_from_later_native_read`. The first three identify which prerequisite was unavailable. The remaining reasons describe the optional later sample. Missing Date, invalid or inconsistent clocks and unusable expiration values provide no remaining-lifetime estimate and cannot change the original case verdict. A hosted publisher must explicitly allowlist these diagnostics before exposing them.

Raw/default SDK cases, authorization instances and each lifecycle scenario have separate run/case metadata. A returned ID requires independent native metadata verification before operator deletion. Review any `unclaimed_candidate_ids` manually in the dedicated lab. An early functional failure retains its first error and does not stop later independent creates, native deletion, expiry or response-loss observations. Dependent checks remain `NOT_RUN` when their own prerequisites are unavailable. Per-case failures cannot be upgraded by a later successful attempt or cleanup.

### Check the stream and the old routes

SDK kill acceptance, synchronous stream closure, eventual stream closure, denial of new requests and physical release have separate results. Synchronous closure must occur between the kill invocation and its successful return. The SDK command sleeps for 180 seconds with an SDK deadline of 150 seconds. It must emit a live marker before the trigger. An early close, a close more than ten seconds after the trigger or the SDK's own timeout fails the stream check. After the runner establishes a valid expiration window, it evaluates the stream's recorded finish time even if the runtime release check fails.

The runner checks the file and command routes together. Either route returning success after the trigger fails the check immediately. A recognized 503 response is transitional. Both routes must confirm absence in the same round within five seconds. After deletion the budget starts at the first post-delete check. For expiration the budget starts at the earliest possible expiration. The legacy router signals absence with 404 and `Not Found`. The SDK-compatible router returns 502 and `The sandbox was not found`. A generic proxy failure never proves absence.

The private route case retains `observations` even when a check fails. Its first row records the first file HTTP response and `after_trigger_s`, followed by command response fields only if the file check allowed that probe. A successful file response fails immediately and leaves the command fields absent. Stream-close cases retain `observed_close_wait_s`, `stream_finished`, `stream_lifetime_s`, `close_after_trigger_s` and `expiry_uncertainty_s` before evaluating their verdict. A negative close time records a stream that ended before the trigger. An unfinished stream has `null` lifetime and close time, and omits pending exit-code and error fields. The existing `stream_error_type` distinguishes the SDK's `TimeoutException` from other observed errors. Raw-default and raw-sixty cases retain `http` as soon as the HTTP helper returns, including when JSON parsing or status validation then fails. A transport exception that returns no status leaves `http` absent. These measurements add diagnostics without changing case verdicts or observation budgets. The content-free E10b summary omits them, so a hosted exporter must explicitly validate any diagnostic fields it publishes.

### Interpret expiration times

Use an authoritative native HTTP `Date` header that reflects the same clock as `expiresAt`. Each request brackets a one-second interval using its send and receive times. The runner intersects those intervals on the monotonic clock for both normal expiry and a lost create response. The final offset range must fit inside ±1.25 seconds and the uncertainty must be at most 250 ms. Missing or ambiguous dates, round trips over 250 ms, inconsistent intervals and detected clock steps invalidate the observation.

The runner checks native Running state and CR identity until the last second before the earliest possible expiration. For normal expiry it also checks live file and command access. It keeps sampling the native state through the uncertainty interval. Termination observed before the latest possible expiration fails the check, including observations whose order relative to expiration is ambiguous. Sampling cannot rule out transitions between requests.

Post-expiration checks start at the latest possible expiration. A successful stream result requires closure no earlier than that bound. The five-second route, ten-second stream and thirty-second release budgets all start at the earliest possible expiration. The report records the offset range and its width in `clock`. Relative times use the latest bound. For a release, `convergence_s` and `convergence_upper_s` give the minimum and maximum observed delay respectively.

Expiry and lost-create-response cases use a finite 60-second native TTL. The response-loss relay forwards exactly one normal SDK create, consumes an actual adapter 201 and drops the response without replay. Discovery must identify exactly one allocation. Within 30 seconds after the scheduled expiration the same UID must become native `Terminated` / CR runtime `Stopped`, or disappear from native API and CR. Both previously present UID runtime directories and the observed UID's Firecracker process must be absent. The directory observer uses `/var/lib/fast-sandbox/firecracker/sandboxes/<UID>` and `jails/firecracker/<first 32 UID characters>` on the original node. Running-process and directory controls are required before the TTL observation.

This implements OSEP T5's **actual finite-TTL reclamation**, owned by the native runtime. There is no 15-second early-delete contract. A retained terminal catalog/CR record is allowed after VM/state release. `expiry-record-cleanup` and `lost-response-record-cleanup` delete those records only after the product result is frozen. Final operator cleanup is recorded separately and cannot turn failed product reclamation into a pass. The release report records when observation began and when the runner confirmed release, both relative to the delete request. These times describe when the runner observed release. VMM and path observations cover only the selected node and UID.

## Complete Gate 1a denominator

`results.json` tracks 95 cases. Five `core_cases` cover preflight, static audit inputs, external receipts, the first SDK loop and operator cleanup. The other 90 cases are the T1–T5 leaves listed in `PLAN` in `scripts/fast-sandbox-env/verify/e2b_evidence.py`. The `denominator` and `coverage` fields apply to those 90 leaves. The `total_cases` and `counts` fields include all 95 cases. A runner failure can fail the run independently of the case counts.

The recorder assigns `result`, `error_type`, `reason`, `elapsed_s` and `later_attempts`. Expected SDK rejections and stream errors are observations in `sdk_error_type` and `stream_error_type`. They cannot change the recorded verdict or replace a failure reason.

The table describes which checks the runner can execute. Every real-backend leaf starts `NOT_RUN`. Local fixtures never populate real results. Clauses enabling later gates in OSEP T1/T2/T5 and T6/T7 are outside this Gate 1a report.

| OSEP row | Built-in observations | Remaining `NOT_RUN` requirements |
|---|---|---|
| T1 | `/v2` create and non-`/v2` delete, trailing-prefix configuration when selected, five unsupported lifecycle operations, unsupported create option, idempotency-header rejection, absence of root E2B GET routes | Root mutation-route absence (`no-root-mutation-routes`) remains untested. Complete later-gate routes/list behavior is outside 1a; only the exercised unsupported option is covered, not every rejected schema field |
| T2 | Raw/SDK omitted default and explicit 60, raw null/bool/integral float/fraction/string/negative/0/1/59/above-limit; SDK 0/1/59/above-limit; missing/wrong control key; kill acceptance, repeated kill and resource release; both retries disabled | SDK null/type serialization; later-gate renewal/connect/info/list/pause semantics are outside 1a |
| T3 | With TLS: authenticated normal SDK command; stdout/stderr, exit 23, command timeout; text, 1 MiB binary roundtrip, overwrite, missing path and private-directory mode/owner | Disconnect semantics, file permission enforcement, enforced size limits, independent daemon provenance, envd-only build/restore, native aggregate readiness, authenticated bootstrap evidence, selected header/hostname configuration coverage |
| T4 | Two distinct IDs/UIDs/live tokens and private file contents; existing-file and harmless command controls with missing, incorrect and peer test tokens (401 for this candidate) | HMAC restart stability, metadata tampering, selectors/ports, management endpoints, direct/peer/localhost bypasses, cold-start/clone/restart races, golden credential and log audits |
| T5 | Mode-specific existing-instance restart, SDK/native deletion, expiry and client-facing create-response loss; no replay, new-request statuses, stream timing and UID runtime release; terminal record cleanup separated | Native create/delete response loss, backend failure/restart, stale admission/cache, observer failure, unknown-state rejection require independent external evidence; remote-router synchronous fencing is not established by teardown alone |

The permissions leaf remains `NOT_RUN` here. Directory mode alone cannot prove file permissions. T4's tampering/bypass/race/audit leaves remain `NOT_RUN` regardless of external input.

`result=FAIL` means at least one failure; exit 2 / `NOT_RUN` means incomplete coverage; exit 0 requires every leaf to pass. The intentionally unimplemented/prohibited leaves keep this tool from advertising complete Gate 1a success. There is no functional-subset green verdict.

## External fault evidence protocol

The operator may supply `external_receipts`, mapping each of `native-create-response-loss`, `native-delete-response-loss` and `observer-failure` to an absolute sanitized JSON path. A producer reads the run ID from the newly created `results.json`, writes each receipt to a temporary file and atomically renames it to its configured path. Final collection waits up to 30 seconds across all configured files. Missing files fail collection. With zero configured files, collection stays `NOT_RUN` and records a zero count. Each receipt has exactly `schema="e10a-external-v1"`, `case`, `run`, `shim_sha256`, `process_mode` and `observations`. Each observation has exactly `elapsed_s`, `event`, `http`, `id`, `uid` and `count`. Events are ordered elapsed seconds relative to that run's start. No raw headers, URLs, response bodies, commands, secrets or free-form messages are accepted.

Each receipt contains 3–100 observations of a single sandbox. Keep the same `id` and lowercase, hyphenated Kubernetes `uid` throughout. Use nondecreasing `elapsed_s` values between 0 and 1,800. Record every stage in the order shown below. Each row represents one event and requires the integer `count=1`. Record each forwarded mutation and its dropped response exactly once, using the original native HTTP status. Give each repeated read its own row within that stage. For `runtime-released`, the count records one observation of release. It says nothing about the number of remaining resources.

| Case | First event and HTTP status | Second event and HTTP status | Last event and HTTP status |
|---|---|---|---|
| `native-create-response-loss` | `forwarded-create` 202 | `response-dropped` 202 | `runtime-released` 200 or 404 |
| `native-delete-response-loss` | `forwarded-delete` 204 | `response-dropped` 204 | `runtime-released` 200 or 404 |
| `observer-failure` | `observer-unavailable` 503 | `route-rejected` 503 | `observer-recovered` 200 |

For `runtime-released`, use 200 when the native record is terminal or 404 when it is absent. Provide separate evidence that the runtime was released. The adapter's 201 in the client-facing loss test belongs to a different HTTP exchange. A mismatch in any receipt fails collection for the batch.

These checks validate structure and correlation only. They cannot authenticate a receipt producer or prove its assertions. The leaf stays `NOT_RUN` and the receipt appears as `external_evidence` pending independent review. A fabricated all-PASS summary is not accepted as execution evidence. Review the event sources, fault-controller one-shot counts, authoritative native/CR observations, VMM/path controls and recovery/access timestamps separately; a list miss never proves no allocation.

For ambiguous 503 responses to raw lifecycle mutations, the runner requires a single `Should-Retry: false` header. The runner records the shim and SDK digests. Review the original version, cache and audit receipts independently. Their hashes establish file identity only. Only `first-sdk-loop` carries the operator's `cache_state` label, even when that attempt fails. All later creates are unclassified. Run cold and hot observations separately. A cold claim needs evidence of cache absence before allocation and a new pull on the actual node. An on-demand pool can already have cached data. For a warm run, record prewarming completion and actual placement. The results file alone cannot establish Gate 1a.
