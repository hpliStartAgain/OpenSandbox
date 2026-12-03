# OpenSandbox E2B Shim (Development)

`components/e2b-shim` is the optional component proposed by [OSEP-0027](https://github.com/opensandbox-group/OpenSandbox/blob/main/oseps/0027-optional-e2b-compatibility.md). This README describes the current development implementation only. It stays out of the docs site until the proof of concept works end to end.

> **Local implementation only.** The lifecycle adapter supports the Gate 1a create/delete slice with private envd initialization; the thin router forwards authenticated envd traffic through native endpoints. Local unit tests use fake native and envd servers. The isolated development loop has also exercised unmodified `e2b==2.62.1` with source-built envd `f32ee8a2` and a fake native backend; see [development instructions and platform limits](DEVELOPMENT.md#isolated-real-envd-sdk-loop). Fast Sandbox and a real native lifecycle backend remain unvalidated; this is not a deployment recipe or a compatibility commitment.

Development commands and dependency guidelines: [DEVELOPMENT.md](DEVELOPMENT.md)

## Service roles

The binary has three service subcommands that share configuration and liveness handling, plus `version` (build information) and `help`:

| Subcommand | Role | Current behavior |
|---|---|---|
| `adapter` | Translate E2B lifecycle requests to the native lifecycle API | Gate 1a create/delete under `compat_prefix`, private envd initialization, `/healthz` |
| `router` | Forward E2B command and file traffic to upstream envd | Token admission, native ownership/state/endpoint resolution, streaming passthrough, `/healthz`; HTTP/1.1 and h2c |
| `serve` | Single co-located adapter/router replica | Separate control/data listeners sharing the real router admission controller; explicit open, close and stream drain |

HTTP behavior:

- `GET /healthz` and `HEAD /healthz` return `200`. The check needs no API key and its body contains no configuration. It only reports that the process is running; it does not check the native backend, envd readiness, or E2B compatibility. There is no `/readyz`.
- Other methods on `/healthz` return `405`.
- The adapter registers lifecycle routes under `compat_prefix`. The router accepts envd paths at the root, using fixed-entrypoint headers or `<port>-<sandboxID>.<domain>`; conflicting selectors are rejected. Only port `49983` is admitted.

All configuration errors are reported before the server starts listening. Errors name the field or category only; they never echo secret values, raw configuration, or URLs.

## Build and run

```bash
make build
./bin/e2b-shim --help
./bin/e2b-shim adapter --config ./e2b-shim.json
```

`--listen` overrides the listen address from the environment and the file. An explicitly empty `--config` is a usage error (exit code `2`). `SIGINT` and `SIGTERM` stop the server with a bounded graceful shutdown.

## Configuration file

The file must contain a JSON object. The loader rejects unknown fields, trailing data, and `null` for top-level fields. Secret fields accept references only. The loader decodes file-based secret references even when an environment override is present. Scalar settings are decoded after applying overrides. Decode and secret-resolution errors precede semantic validation errors.

```json
{
  "listen": "127.0.0.1:8080",
  "compat_prefix": "/compat/e2b",
  "native_api_url": "https://opensandbox.example.internal/v1",
  "adapter_id": "e2b-shim-dev",
  "domain": "sandbox.example.internal",
  "hmac_key_version": "v1",
  "timeout_default_seconds": 300,
  "timeout_min_seconds": 60,
  "timeout_max_seconds": 3600,
  "templates": [
    {
      "template_id": "base",
      "aliases": ["base-envd"],
      "native_template_id": "envd-only-base",
      "revision": "envd-only-base.rev-1",
      "default_user": "user",
      "expected_envd_version": "0.8.0"
    }
  ],
  "adapter_api_key": { "env": "MY_ADAPTER_API_KEY" },
  "native_api_key": { "file": "/run/secrets/native-api-key" },
  "hmac_key": { "file": "/run/secrets/hmac-key" }
}
```

| Field | Required | Default | Rules |
|---|---|---|---|
| `listen` | No | `127.0.0.1:8080` | `host:port` with a decimal port `0`–`65535`. The host may contain letters, digits, and `.-_:[]`. An empty host listens on all interfaces. |
| `compat_prefix` | No | `/compat/e2b` | Absolute path below `/`. One trailing `/` is removed. Disallows queries, fragments, `%`, `\`, whitespace, control characters, and empty, `.` or `..` segments. Must not be `/healthz` or start with `/healthz/`. |
| `native_api_url` | Yes | — | Hierarchical `http` or `https` URL with a host. A base path such as `/v1` is allowed. An explicit port must be `1`–`65535`. No user info, query, or fragment. Both service roles use it for native lifecycle and endpoint queries. |
| `adapter_id` | Yes | — | Deployment identity for the future E2B `clientID`, persisted as a native sandbox metadata label value. Must match Fast Sandbox label-value syntax `^[A-Za-z0-9]([-_.A-Za-z0-9]*[A-Za-z0-9])?$` (1–63 ASCII characters; no whitespace, control characters, or `@`). |
| `domain` | No | empty | Bare host name. Disallows `/`, `?`, `#`, `@`, `:`, whitespace, and control characters. |
| `hmac_key_version` | Yes | — | HMAC key configuration label, persisted as a native sandbox metadata label value. Must match Fast Sandbox label-value syntax `^[A-Za-z0-9]([-_.A-Za-z0-9]*[A-Za-z0-9])?$` (1–63 ASCII characters; no whitespace, control characters, or `@`). |
| `timeout_default_seconds` | No | `300` | Integer. Omitted-timeout default for create and connect policy evaluation. |
| `timeout_min_seconds` | No | `60` | Integer, at least `1`. |
| `timeout_max_seconds` | Yes | — | Integer. Copy it explicitly from the native deployment; the scaffold does not verify it against the native server. |
| `templates` | No | `[]` | See below. An empty list means no template is available. |
| `adapter_api_key`, `native_api_key`, `hmac_key` | Yes | — | Secret reference: exactly one of `{"env": "NAME"}` or `{"file": "/path"}`. |

Timeouts must be integer seconds and satisfy `timeout_min_seconds` ≤ `timeout_default_seconds` ≤ `timeout_max_seconds`. Each value must fit in a Go `time.Duration` after conversion to nanoseconds (at most `9223372036` seconds). Request-level timeout evaluation is implemented as pure functions in `pkg/rules` and is not yet wired to HTTP endpoints.

Each element of `templates` must be an object with a non-empty `template_id`, `native_template_id`, `revision`, `expected_envd_version`, and `default_user`. `revision` is persisted as a native sandbox metadata label value and must match Fast Sandbox label-value syntax `^[A-Za-z0-9]([-_.A-Za-z0-9]*[A-Za-z0-9])?$` (1–63 ASCII characters; `@` is disallowed). Omitting `aliases` or setting it to `null` means an empty list, and each alias must be non-empty. Whitespace and control characters are disallowed in the required fields and in aliases. Template IDs and aliases share one selector namespace and must be unique across all mappings, and each `revision` must be unique. Three optional per-template fields are also supported (explicit JSON `null` is rejected on all three): `ready` (boolean, default `true`; `false` blocks new creates while keeping `revision` lookup available for existing owned instances), `profile_compatible` (boolean, default `true`; `false` blocks new creates for incompatible mappings), and `timeout_max_seconds` (integer tightening the per-template ceiling within `timeout_min_seconds`..`timeout_max_seconds`). The configuration loader does not query native template readiness over the network.

The required `default_user` must match `^[a-z_][a-z0-9_-]{0,31}$`; explicit `root` is allowed. The image must contain the account. Omission is a configuration error. With envd 0.8.0, bootstrap verifies the effective user through `X-Envd-Defaults`. envd does not check account existence at `/init`; a missing account returns 401 on first use.

## Gate 1a Create Options Inventory

`pkg/rules.ValidateCreateRequest` evaluates every field of the pinned `e2b==2.62.1` `NewSandboxV2` and legacy `NewSandbox` models before any allocation or side effect:

| Field | Gate 1a disposition | Rationale & validation rule |
|---|---|---|
| `templateID` | Accept | Required non-empty JSON string; resolved against approved, ready, profile-compatible `templates` (`template_id` or `aliases`) and recorded by canonical `revision`. |
| `timeout` | Accept | Optional JSON integer seconds (`timeout_default_seconds` = `300` when omitted); must satisfy `timeout_min_seconds`..effective template/profile max without clamping or rounding; `null`, booleans, floats (including `60.0`), scientific notation, strings, and overflow are rejected. |
| `metadata` | Accept | Optional `map[string]string` (`{}` or omitted accepted; `null`, non-object, duplicate keys, or non-string values rejected); keys must be 1–63 character Fast Sandbox DNS labels (`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`) outside reserved `opensandbox.io/` and `e2b-shim-` prefixes, and values must be 1–63 character label values (`^[A-Za-z0-9]([-_.A-Za-z0-9]*[A-Za-z0-9])?$`). |
| `envVars` | Accept | Optional `map[string]string` (`{}` or omitted accepted; `null`, non-object, duplicate keys, or non-string values rejected); keys must be non-empty without `=` or NUL bytes, and values must contain no NUL bytes. The adapter passes these values to envd in its private `POST /init` request. The isolated SDK check uses the default environment. |
| `autoPause` | Accept default only | Omitted or `false` accepted; `true` rejected (`ErrUnsupportedOption`) because automatic pause on timeout is excluded from Gate 1a; `null` or non-boolean rejected. |
| `autoPauseMemory` | Reject | Omitted only; any explicit value (`true`, `false`, `null`, etc.) rejected (`ErrUnsupportedOption`) because auto-pause snapshot modes are excluded. |
| `autoResume` | Reject | Omitted only; any explicit value rejected (`ErrUnsupportedOption`) because automatic resume is excluded. |
| `secure` | Accept default only | Legacy `NewSandbox` field; omitted or `true` accepted because envd communication is always authenticated; `false` rejected (`ErrUnsupportedOption`); `null` or non-boolean rejected. |
| `allow_internet_access` | Accept default only | Omitted or `true` accepted; `false` rejected (`ErrUnsupportedOption`) rather than ignoring requested internet egress denial; `null` or non-boolean rejected. |
| `network` | Reject | Omitted only; any explicit value rejected (`ErrUnsupportedOption`) rather than ignoring per-sandbox network policy rules. |
| `mcp` | Reject | Omitted only; any explicit value rejected (`ErrUnsupportedOption`) because E2B MCP server configuration is unsupported. |
| `iam` | Reject | Omitted only; any explicit value rejected (`ErrUnsupportedOption`) because E2B workload identity is unsupported. |
| `volumeMounts` | Reject | Omitted only; any explicit value rejected (`ErrUnsupportedOption`) because E2B volume mounts are unsupported and rejected in native template mode. |
| Unknown fields | Reject | Any unrecognized field (`ErrUnknownField`), duplicate JSON key (`ErrDuplicateField`), non-object body, or trailing token is rejected before side effects. |

## Environment variables

Environment variables override the file. An explicit empty value is used as the override and checked against the field rules.

| Variable | Overrides |
|---|---|
| `E2B_SHIM_LISTEN` | `listen` (the `--listen` flag overrides this variable) |
| `E2B_SHIM_COMPAT_PREFIX` | `compat_prefix` |
| `E2B_SHIM_NATIVE_API_URL` | `native_api_url` |
| `E2B_SHIM_ADAPTER_ID` | `adapter_id` |
| `E2B_SHIM_DOMAIN` | `domain` |
| `E2B_SHIM_HMAC_KEY_VERSION` | `hmac_key_version` |
| `E2B_SHIM_TIMEOUT_DEFAULT_SECONDS` | `timeout_default_seconds` |
| `E2B_SHIM_TIMEOUT_MIN_SECONDS` | `timeout_min_seconds` |
| `E2B_SHIM_TIMEOUT_MAX_SECONDS` | `timeout_max_seconds` |
| `E2B_SHIM_TEMPLATES` | `templates`, as a JSON array with the same schema |
| `E2B_SHIM_ADAPTER_API_KEY` or `E2B_SHIM_ADAPTER_API_KEY_FILE` | `adapter_api_key` |
| `E2B_SHIM_NATIVE_API_KEY` or `E2B_SHIM_NATIVE_API_KEY_FILE` | `native_api_key` |
| `E2B_SHIM_HMAC_KEY` or `E2B_SHIM_HMAC_KEY_FILE` | `hmac_key` |

Precedence, highest first: `--listen` flag, environment variable, configuration file, default. `--config` is optional; without it, all required settings must come from the environment.

## Secrets

- A secret comes from one source. Setting both `E2B_SHIM_X` and `E2B_SHIM_X_FILE` for the same secret is an error.
- Missing, empty, or unreadable secrets are errors.
- For file sources, one trailing `\n` or `\r\n` is removed. No other trimming is applied. Environment values are used as is.
- Loaded secrets are redacted in every formatted, JSON, and log output of the configuration.

## Router admission and forwarding

Run `e2b-shim router` with the same native API, adapter identity, HMAC key/version, template revisions and domain configuration as the adapter. TLS termination belongs to the operator entrypoint; the router accepts HTTP/1.1 and unencrypted HTTP/2 (h2c). No additional dependency or configuration field is required.

Every client request resolves one sandbox and port, verifies `X-Access-Token` before native calls, then checks native ownership, `Running`, non-expiration, and the native port `49983` endpoint. Token possession stands in for completed initialization because the adapter returns it only after private `/init` succeeds and deletes instances whose initialization fails. This relies on the OSEP's trusted native administrative scope and protected stable HMAC key; metadata alone is not authorization.

Positive native state/endpoint results are cached for at most two seconds, capped by native expiration. Failures are not cached, and refresh errors fail closed. Every active forwarding request also observes fresh native state, expiration and endpoint routing at most every two seconds, with a two-second observation budget capped by its last observed absolute expiration. Non-running/absent state, unknown observations, changed routing or expiration cancel the stream without replay. The nominal detection window for a direct native change is up to four seconds, plus scheduling and transport cancellation; this is not an instantaneous revocation guarantee. A concurrent renewal not observed before the previous deadline can conservatively end a stream; a new request must resolve current native state.

`router.Handler` implements `adapter.AdmissionController` and the structural capability `CloseAndDrain(context.Context, string) error`; `Close` delegates to that capability. Closing first denies new requests, invalidates cached routing and fences pending native lookups, then cancels registered operations and waits up to five seconds (or the caller's shorter deadline) for local forwarding and observation to end. A failed or timed-out drain retains denial and must not satisfy deletion/pause success. Cancellation interrupts downstream read/write waits as well as upstream requests. Confirmation concerns local transport forwarding, not guest process exit, bytes already delivered/buffered, checkpoint completion or physical resource release. Network operations and waits run without the admission mutex. Lifecycle callers must serialize explicit reopen against close and independently prove native deletion or pause/resume completion and same-instance readiness; `Open` checks fresh native state/routing, not checkpoint/attempt continuity.

The separate `adapter` command still uses `MemoryAdmissionController`, which has no `CloseAndDrain` capability and cannot close a separately running router. That mode does not establish OSEP deletion condition (1) or completed pause suspension. Standalone router calls to `Close` retain denial until explicit `Open` or process exit; those local tombstones are not durable. Native observation and cancellation still apply to its active streams.

The router uses `httputil.ReverseProxy.Rewrite` with immediate flushing, without full-body buffering, protocol translation, redirects, or request replay. The native endpoint supplies the upstream host/base URL and routing headers; client native routing headers and hop-by-hop headers are removed before injection. SDK selectors and `X-Access-Token` remain available to envd. Native base-path/query scope is preserved while the incoming envd path/raw query is appended. Upstream response status, end-to-end headers, body and trailers pass through unchanged.

Client access to `/envs`, `/metrics`, `/init`, `/upgrade`, `/freeze`, `/unfreeze`, `/collapse`, `/fsfreeze`, and `/fsthaw` is rejected before native queries, including normalized aliases and subpaths. These management operations come from the [pinned envd route table](https://github.com/e2b-dev/runtime/blob/f32ee8a2a50052f32e3632ceb451111a98dd5104/packages/envd/internal/api/api.gen.go#L931-L948) and [upgrade registration](https://github.com/e2b-dev/runtime/blob/f32ee8a2a50052f32e3632ceb451111a98dd5104/packages/envd/main.go#L402). Other envd methods are forwarded without an RPC whitelist; that does not establish compatibility for untested methods. Router-generated errors use value-free JSON `{ "code": <status>, "message": "<status text>" }`; each request logs only status and duration.


## Single-replica co-located mode

Use `serve` when lifecycle operations need to share actual data-plane admission. Bind both listeners before exposing either one; TLS termination and access to these listeners remain operator responsibilities. Existing `adapter` and `router` commands are retained.

```bash
./bin/e2b-shim serve --config ./e2b-shim.json \
  --listen 127.0.0.1:8080 --router-listen 127.0.0.1:8081
```

Use the pinned SDK's fixed overrides: `api_url="http://127.0.0.1:8080/compat/e2b"` and `sandbox_url="http://127.0.0.1:8081"` (plus the configured API key). Keep `E2B_CONNECTION_RETRIES=0` and `retries=0` for evidence runs. `--router-listen` is required only for `serve`; it has no file/environment default. Each listener serves its own `/healthz`, which remains liveness only. A listener failure or SIGINT/SIGTERM stops both listeners and cancels/drains known data requests; failed drain/shutdown exits nonzero.

Only `serve` sets `RequireOpen`: a valid token/native Running observation alone cannot admit an ID. Create opens admission only after initialization; explicit Close keeps it denied even when native deletion fails. Closed/drained records can be removed because missing IDs are denied. On restart, all prior IDs remain denied until an explicit lifecycle reconciliation opens them; startup does not rerun `/init`, resume or recreate them. Baseline connect/pause remain unsupported, so existing sessions need operator recovery or finite native expiry rather than an automatic reconnect promise. This patch adds no persistent operation record and does not establish Gate 1b restart recovery. Run exactly one replica, and route every control/data request to it: multiple replicas or mixed co-located/standalone listeners have no shared closure confirmation. Native administrators remain unfenced; physical reclamation and native lifecycle/checkpoint races require separate real-backend evidence.

## Limitations

- `defaultWorkdir` is not set; the envd default applies.
- The SDK and source-built envd were tested together with a fake native backend. End-to-end verification with the native lifecycle server on KVM-backed Fast Sandbox is pending. The isolated run did not exercise the official envd release binary or native Linux/amd64 hardware.
- `/healthz` is liveness only.
- `timeout_max_seconds` is not checked against the native server.
- Template mappings are not checked against native templates.

## Independent native lifecycle prototype

The experimental `serve --native-prototype` profile is reserved for the independently deployed OSEP-0027 native lifecycle prototype. It uses the existing native API key and tenant scope over authenticated REST. It requires the co-located router's real admission drain; separate `adapter`/`router` processes cannot enable it. The default profile keeps manual pause unsupported. An older native server cannot establish the prototype proof and fails closed without falling back to an unfenced pause.

Manual pause accepts only a JSON object with `memory` omitted or `true`. It drains E2B transport streams before submitting one fenced native pause, then waits for the same sandbox ID/UID, exact committed generation, and opaque full-state checkpoint/release evidence. An already paused instance returns `409` only after the same complete checkpoint is reconciled across the drain. Other conflicts or uncertain outcomes return `503` with `Should-Retry: false`. There is no mutation replay, reinitialization, reset, recreation, or automatic admission reopening. Paused lifetime retains the existing native expiry.

This is a separate prototype configuration, not compatibility with the original native server or a Gate 1b acceptance claim. The exact prototype wire and the frozen implementation/verification identities must be pinned together by the deployment operator. With the prototype native server at a separate management URL configured as `native_api_url`, run:

```bash
./e2b-shim serve --config ./prototype.json --router-listen 127.0.0.1:8081 --native-prototype
```

The native server must independently enable `kubernetes.e2b_lifecycle_prototype_enabled`; the shim flag cannot enable or upgrade it. The REST client calls `GET /internal/e2b/sandboxes/{id}/pause-state` and exactly one conditional `POST /internal/e2b/sandboxes/{id}/pause` relative to the existing `/v1` API URL. The request fence is namespace/UID/generation, not a new credential. The protocol marker is `e2b-lifecycle-v1`. No Kubernetes or FastPath credentials are given to the shim.

A missing/disabled proof route returns `503` for an otherwise present owned instance; it never falls back to ordinary unfenced REST pause. Proof-route `404` is only projected as sandbox not found after the ordinary scoped lookup independently confirms absence or termination. Initial transition/failure states return `503`; after an exact successful pause receipt, temporary `Pending`/`Running`/`Pausing` at that committed generation may converge through bounded read-only polling. Native `409`, `412`, lost responses and malformed receipts cannot become the SDK's already-paused `409`.

The prototype uses pre/post authoritative checks for expiry and deletion around existing native UID/generation CAS; it cannot atomically prevent every late submission. A `503` can follow an accepted native mutation. The shim never replays it or infers a success receipt after restart. Final observations describe a point in time and cannot fence subsequent native administrators. The co-located mode remains single replica and denies existing IDs after process restart. The read-only connect extension below shares a per-ID gate with pause/delete and never reopens closed or unknown admission.

## Experimental Running connect

In the co-located single-replica `serve --native-prototype` mode, `POST /v2/sandboxes/{id}/connect` under `compat_prefix` can return `200` for an owned, authenticated `Running` instance whose existing expiration already meets the requested duration. The option remains off by default. This path uses the separately deployed prototype server's authenticated `e2b-lifecycle-v1` observation endpoint; an older server without it returns `503`, rather than treating the missing capability as a missing sandbox.

Connect accepts an omitted timeout (300 seconds by default) or a positive integer within the immutable template/profile maximum. There is no create-time minimum for connect. `memory` may be omitted or `true`; `false` and other explicit modes are rejected. The client derives the original envd token, probes the existing daemon without `/init`, resolves native routing afresh, and confirms that trusted in-process router admission is already open. Connect never calls `Open`: explicit closes and failed drains remain closed, and unknown admission after process restart returns `503` until a separate trusted recovery protocol is available. Already-open running sessions retain their streams. Observations around admission must retain the same namespace, UID, generation, ownership and expiration, and the final routing tuple must match the probed one. These are observations, not locks against later native administrators.

With the authenticated native prototype v2, a deadline requiring extension uses one conditional `/expiration` submission bound to namespace, UID, generation and the exact old deadline. The target is computed once from the original attempt start and truncated downward to a future whole second; it is never recomputed or rounded up. Exact successful receipt and fresh native reads are required, followed by refreshed endpoint/token checks. Bad or lost receipts remain `503` with `Should-Retry: false` after bounded read-only reconciliation, even when the deadline changed. There is no unconditional renewal fallback, and a v1-only server without the helper fails closed. Paused instances also return `503` until a separately reviewed conditional renewal/resume protocol can prove same-checkpoint restoration. Known transitions return `409`; failed/unknown states return `503`; absent, terminal, expired or unowned objects return `404`. The shared per-ID process gate serializes pause, connect and delete in this mode; it does not fence another process or native administration. Real KVM full-state resume and SDK `201` acceptance remain unvalidated.

The local `tests/connect/check.py` test uses unmodified `e2b==2.62.1`, the normal `serve` CLI and loopback native/envd fixtures. It checks class/instance connect, original token retention, rejection after router restart, existing trusted admission and a file read through the normal router, plus default-off and rejected paths. It does not establish real envd or runtime continuity.

Envd version evidence is the actual version observed by the normal trusted `/init` at create, retained in the serving router's existing admission record. The record binds namespace, UID, native generation, createdAt, expiresAt, adapter/key scope and template revision. A read-only metrics Probe proves only original-token authentication (200 with token, 401 without); it neither needs nor returns a version header. A missing record, closed/expired admission, restart, or unexplained identity/generation/expiry change returns `503`, even when native state is Running. Only one exact successful conditional expiration receipt and matching Running observation can advance the same record's generation/deadline while retaining its measured version. No separate evidence table, re-init or reconnect Open is introduced.

The original `/metrics` version-header assumption is preserved as a failing regression in the prior frozen candidates. The fixed ELF measurement and pinned source confirm that `X-Envd-Version` comes from `/init`, not `/metrics`. This revision fixes that source assumption using existing in-process facts; it does not establish KVM or real native-server end-to-end acceptance. WIRE v2 Pending receipts allow bounded, read-only convergence only for the exact successful CAS postimage; unknown outcomes are not replayed or inferred successful.
