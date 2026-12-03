---
title: E2B Gate 1a real-backend observations
description: Opt-in E10a observations and the complete T1–T5 Gate 1a denominator for an existing isolated Fast Sandbox lab.
---

# E2B Gate 1a real-backend observations

E10a is an operator-only observation tool for an existing Linux/amd64 KVM lab, READY envd-only template and reviewed shim binary. It does not provision infrastructure, install software, issue certificates or change product behavior. It uses the unmodified `e2b==2.62.1` SDK with HTTP/1.1, `retries=0` and `E2B_CONNECTION_RETRIES=0`. E5's community suite and E10b's manual CI are separate work.

## Inputs and execution

Use a dedicated, exclusively owned lab with native API access on loopback, Kubernetes read access to a dedicated `kind-*` context and Docker permission to execute fixed read-only observation commands inside the explicitly listed kind node containers. The runner creates/deletes only run-correlated test sandboxes through lifecycle APIs. Supply `E10_NATIVE_API_KEY` through the credential broker's process environment; keep credentials out of JSON, arguments, receipts and shell tracing. Prepare the Python environment and binary separately from a reviewed dependency set.

The JSON run spec has these required fields:

```json
{
  "native_url": "http://127.0.0.1:18080/v1",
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
  "process_identity": {"uid": 12345, "gid": 12345, "trust": "dedicated"},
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

Set `timeout_max_seconds` to the selected shim profile ceiling. Supply a sanitized JSON projection of the mounted native configuration for the tested deployment in `native_timeout_receipt`. Include `server_sha`, the absolute `config_mount` path and `server.max_sandbox_timeout_seconds` with `present` and `value_seconds`. An absent setting on the pinned prototype uses `false` and `null` and leaves the native ceiling unset. An explicit native limit must cover both the 300-second default and the chosen profile ceiling. Preflight records both limits and the receipt digest. E10a omits both `timeout_default_seconds` and `timeout_min_seconds` from generated shim config, preserving product defaults 300 and 60. Raw create omits the timeout field; SDK create omits the keyword argument. Native `expiresAt - createdAt` must be 300 seconds, within one second of timestamp precision. Separate explicit-60 cases and raw/SDK invalid-value cases check rejection without clamping. Raw null, boolean, integral float, fractional float and string checks do not establish how the SDK serializes those inputs; `sdk-null-type-errors` remains `NOT_RUN`.

Run with a new output directory:

```bash
E2B_COMPAT_VERIFY=1 E10_PYTHON=/absolute/path/venv/bin/python \
  ./scripts/fast-sandbox-env/integration-env.sh verify-e2b-compat \
  --spec /absolute/path/run.json --output /absolute/path/new-evidence
```

Without opt-in, the entrypoint exits 2 before reading the spec, importing the SDK or contacting services. The test sequence has a 900-second deadline. Operator cleanup and external receipt collection then share a separate 180-second deadline. Each request, process stop and observation loop also has a timeout. The runner emits sanitized status records, not exception messages, tokens, signed endpoint URLs or process logs. Mutation requests are never automatically replayed. Repeated kill is a separately named contract check; repeated GETs observe convergence.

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

`process_mode=separate` starts adapter and router as different processes; restarting the adapter leaves the router process alive. `process_mode=serve` requires a separately reviewed binary supporting `serve --listen ... --router-listen ...`, fixed distinct `listen_ports`, and restarts both listeners together. The baseline binary need not support `serve`; lack of that candidate is a missing dependency, not a pass. The result records the mode and binary hash. Never combine evidence from these modes. Historical single-process restart failed to read an existing Running instance with the same ID/UID (503); changing the harness does not fix that product failure.

### Split IPC and dedicated process identities (R4)

For `d3e2b88b2caed1f22099f5f24d8eb0b52e131cac`, keep `process_mode="separate"` and add `admission_ipc=true`. The ordinary CLI entry starts the router first, then the adapter, passing the same private `--admission-dir` to both. Adapter-only restart keeps the router, socket, configuration and keys. Without this option, the original separate-process topology is retained; `process_mode="serve"` still starts one dual-listener process and rejects the IPC option. `process_mode` remains `separate` or `serve` for the frozen E10b projector; private `admission_transport` metadata distinguishes IPC, shared memory and independent memory. The 95 case names, order and result schema are unchanged.

All owned shim processes require explicit `process_identity` with exactly integer `uid`, integer primary `gid` and `trust="dedicated"`. Replace the example numbers with an existing ordinary account reserved for this trusted deployment, including an externally reserved transient identity if desired. The runner does not create users or prove that an account is exclusive; the operator must establish that trust and keep its reservation active through shutdown. Linux UIDs start at 1000, macOS at 501; root and the generic nobody UID are rejected. A non-root launcher must already have that UID and primary GID, with no group membership beyond that GID. A root operator launcher drops each shim to the requested UID/GID and clears supplementary groups. Old root/shared-identity run specs must add this security input; there is no fallback to root.

The runner uses a fresh canonical private directory under the system `/tmp` target, stages the hash-verified binary as `0500` and configuration references as `0400`, and gives both files and their `0700` parent to the chosen UID. This avoids dependence on the account being able to traverse a root-only source checkout. IPC ancestors follow the shim's existing UID/root ownership and writable-directory rules; symlinks are rejected and root-owned sticky temporary ancestors are allowed. The short socket path is checked before launch. The router must create an owned `0700` IPC directory and owned `0600` Unix socket before adapter startup. The runner never repairs unsafe socket/directory permissions, removes a foreign socket or disables peer/scope/boot checks. Binary changes require a new approved hash; startup health is only liveness.

Existing `functional(spec, results, pair, native, Sandbox, cleanup_alarm=False)` callers retain their call signature and default signal behavior. They must supply the same validated identity inputs, a fresh safe directory and call `pair.start_all()` for IPC ordering. They remain responsible for preflight, retry controls, SDK import, bounded execution and guaranteed `pair.close()`. Prefer invoking the unchanged CLI from a programmatic caller to retain all preflight, alarm and cleanup behavior; R4 supplies a separate minimal integration diff. A caller must preserve exit 2 as incomplete coverage and cannot manufacture a preflight PASS.

## Independent cases and resource release

Raw/default SDK cases, authorization instances and each lifecycle scenario have separate run/case metadata. An early functional failure retains its first error and does not stop later independent creates, native deletion, expiry or response-loss observations. Dependent checks remain `NOT_RUN` when their own prerequisites are unavailable. Per-case failures cannot be upgraded by a later successful attempt or cleanup.

SDK kill acceptance, stream completion at kill return, later stream completion, new-request denial and final native/CR/VMM/runtime-directory release are separate results. A stream test requires a live stdout marker before mutation and excludes the stream's own timeout. The workload sleeps for 180 seconds and the SDK deadline is 150 seconds. A failed stream assertion does not suppress resource checks. Public-route observations retain status and elapsed time even on assertion failure. `access_revocation` and `route_absence` are separate: 404 confirms route absence, while 503 can confirm access rejection only with independently observed native absence/termination for the original UID, or confirmed shared-admission SDK kill and synchronous stream closure. Native existence remains `PRESENT` or `UNKNOWN` when that is all the observer establishes. A generic 503, observer failure, or native absence while the file remains readable does not pass. A measured 503→404 transition retains both samples. No route verdict asserts completed deletion or physical release; those results remain separate. The five-second route budget is a test observation window, not a product SLA.

Expiry and lost-create-response cases use a finite 60-second native TTL. The response-loss relay forwards exactly one normal SDK create, consumes an actual adapter 201 and drops the response without replay. Discovery must identify exactly one allocation. Within a 90-second observation budget the same UID must become native `Terminated` / CR runtime `Stopped`, or disappear from native API and CR. Both previously present UID runtime directories and the observed UID's Firecracker process must be absent. The directory observer uses `/var/lib/fast-sandbox/firecracker/sandboxes/<UID>` and `jails/firecracker/<first 32 UID characters>` on the original node. Running-process and directory controls are required before the TTL observation.

This implements OSEP T5's **actual finite-TTL reclamation**, owned by the native runtime. There is no 15-second early-delete contract. A retained terminal catalog/CR record is allowed after VM/state release. `expiry-record-cleanup` and `lost-response-record-cleanup` delete those records only after the product result is frozen. Final operator cleanup is recorded separately and cannot turn failed product reclamation into a pass. VMM/path observations cover the selected node and UID; they do not prove absence of all leaked storage or resources elsewhere.

## Complete Gate 1a denominator

`PLAN` in `scripts/fast-sandbox-env/verify/e2b-compat.py` enumerates every leaf below. `results.json` includes each leaf, its status and T1–T5 counts. The table describes executable coverage, not completed acceptance. Every real-backend leaf starts `NOT_RUN`; local fixtures never populate real results. Clauses enabling later gates in OSEP T1/T2/T5 and T6/T7 are outside this Gate 1a report.

| OSEP row | Built-in observations | Remaining `NOT_RUN` requirements |
|---|---|---|
| T1 | `/v2` create and non-`/v2` delete, trailing-prefix configuration when selected, five unsupported lifecycle operations, unsupported create option, idempotency-header rejection, absence of root E2B GET routes | Root mutation-route absence (`no-root-mutation-routes`) remains untested. Complete later-gate routes/list behavior is outside 1a; only the exercised unsupported option is covered, not every rejected schema field |
| T2 | Raw/SDK omitted default and explicit 60, raw null/bool/integral float/fraction/string/negative/0/1/59/above-limit; SDK 0/1/59/above-limit; missing/wrong control key; kill acceptance, repeated kill and resource release; both retries disabled | SDK null/type serialization; later-gate renewal/connect/info/list/pause semantics are outside 1a |
| T3 | With TLS: authenticated normal SDK command; stdout/stderr, exit 23, command timeout; text, 1 MiB binary roundtrip, overwrite, missing path and private-directory mode/owner | Disconnect semantics, file permission enforcement, enforced size limits, independent daemon provenance, envd-only build/restore, native aggregate readiness, authenticated bootstrap evidence, selected header/hostname configuration coverage |
| T4 | Two distinct IDs/UIDs/live tokens and private file contents; existing-file controls and six missing/wrong/other-instance token rejections | HMAC restart stability, metadata tampering, selectors/ports, management endpoints, direct/peer/localhost bypasses, cold-start/clone/restart races, golden credential and log audits |
| T5 | Mode-specific existing-instance restart, SDK/native deletion, expiry and client-facing create-response loss; no replay, new-request statuses, stream timing and UID runtime release; terminal record cleanup separated | Native create/delete response loss, backend failure/restart, stale admission/cache, observer failure, unknown-state rejection require independent external evidence; remote-router synchronous fencing is not established by teardown alone |

The permissions leaf remains `NOT_RUN` here. An independent TLS field sample reported a private-file permission assertion **FAIL**; a successful private-directory check cannot supersede that finding. No exploit, privilege-bypass or adversarial isolation reproduction is included. T4's tampering/bypass/race/audit leaves remain `NOT_RUN` regardless of external input.

`result=FAIL` means at least one failure; exit 2 / `NOT_RUN` means incomplete coverage; exit 0 requires every leaf to pass. The intentionally unimplemented/prohibited leaves keep this tool from advertising complete Gate 1a success. There is no functional-subset green verdict.

## External fault evidence protocol

The operator may supply `external_receipts`, mapping each of `native-create-response-loss`, `native-delete-response-loss` and `observer-failure` to an absolute sanitized JSON path. A producer reads the run ID from the newly created `results.json`, writes each receipt to a temporary file and atomically renames it to its configured path. Final collection waits up to 30 seconds across all configured files. Missing files fail collection. With zero configured files, collection stays `NOT_RUN` and records a zero count. Each receipt has exactly `schema="e10a-external-v1"`, `case`, `run`, `shim_sha256`, `process_mode` and `observations`. Each observation has exactly `elapsed_s`, `event`, `http`, `id`, `uid` and `count`. Events are ordered elapsed seconds relative to that run's start. No raw headers, URLs, response bodies, commands, secrets or free-form messages are accepted.

Create-loss receipts require `forwarded-create`, `response-dropped` and `runtime-released`; delete-loss requires `forwarded-delete`, `response-dropped` and `runtime-released`. Forwarded mutations must have count 1 and an accepted 201/202/204 status. Observer failure requires `observer-unavailable`, `route-rejected` (503) and `observer-recovered`. IDs, UIDs, current run, exact shim hash, mode and event ordering are checked. Missing fields/events fail receipt validation.

These checks validate structure and correlation only. They cannot authenticate a receipt producer or prove its assertions. The leaf stays `NOT_RUN` and the receipt appears as `external_evidence` pending independent review. A fabricated all-PASS summary is not accepted as execution evidence. Review the event sources, fault-controller one-shot counts, authoritative native/CR observations, VMM/path controls and recovery/access timestamps separately; a list miss never proves no allocation. Historical JSONL receipts belong to their original runs and cannot be imported as current-run passes.

Version, cache and nonsecret audit receipts are hashed; hashes prove file identity, not truth or freshness. The running shim digest and installed SDK version are measured, while remaining tuple/cache fields are operator-supplied claims requiring source review. Only the first raw-default create is labeled with the supplied cache state; other creates are unclassified. Run cold and hot separately and retain placement/cache evidence. Review original receipts and failures alongside results; one editable JSON file cannot independently establish Gate 1a.

## E10b dependency

E10a ships no new manual workflow and performs no online dependency installation. Manual CI remains `NOT_RUN` until E10b provides a fail-closed chain: exact Python patch/artifact identity, all SDK/transitive versions and wheel hashes locked, offline wheelhouse with `--no-index --require-hashes`, immutable action SHAs, checkout `persist-credentials: false`, spec/binary/receipt identity verification, and credential injection only after those checks. E10b must preserve this spec/result schema, individual case statuses, process mode, TLS verification and complete denominator. It may not relabel E10a `NOT_RUN` or historical failures as a CI pass.
