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

- `GET /healthz` and `HEAD /healthz` return `200`. The check needs no API key and its body contains no configuration. It only reports that the process is running; it does not check the native backend, envd readiness, or E2B compatibility. Readiness is separate and available only on the optional private operations listener.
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

## Private operations (E17 candidate)

`adapter`, `router` and single-replica `serve` accept `--operations-listen 127.0.0.1:9091` (or an IPv6 loopback IP). Default: disabled. The address must be a literal loopback IP; DNS names, wildcard/public binds and invalid ports fail before listening. This adds one listener inside the existing process. Keep it private; do not publish or proxy it through a user entrypoint. Loopback HTTP depends on the local/Pod network boundary; no TLS or network policy is provisioned here.

Enabling operations requires a separate `operations_api_key` secret reference, such as `{"file":"/run/secrets/e2b-operations-key"}` or `{"env":"MY_OPERATIONS_KEY"}`. `E2B_SHIM_OPERATIONS_API_KEY` and `E2B_SHIM_OPERATIONS_API_KEY_FILE` follow the existing secret precedence/redaction rules. This key is optional when operations is disabled. It must differ from the adapter key, native key and HMAC key. Monitors need only this read-only key in `X-API-KEY`; it does not authorize lifecycle requests. Exact `GET`/`HEAD /readyz` and `/metrics` are authenticated; unsupported methods return `405`. No management routes are added to the user listeners. `/healthz` and other defaults keep their existing behavior.

Readiness requires the normal startup configuration and resolved protection secrets, plus one authenticated native single-object GET using the existing native client. The probe uses `fsb-00000000-0000-4000-8000-000000000027` to select Fast Sandbox on composite servers. A matching object or a structured `FSB::SANDBOX_NOT_FOUND` response confirms that the Fast Sandbox read route answered. The probe does not measure pool capacity, CRD health or guest readiness. Generic path `404`, redirects, invalid responses and errors fail closed. There are no shim list/endpoint/envd calls, mutations or application retries. Concurrent probes share a call, with a two-second deadline and one-second success/failure cache. Native GET may initialize a namespace informer and its initial LIST/WATCH internally; this backend cost is not eliminated or measured by the shim's single-object call.

`/readyz` returns `200 ready` or `503 not ready: <class>`. Classes are bounded: `unknown`, `config`, `auth`, `transport`, `schema`, `redirect`, `backend_unavailable`, `draining` (and `ready` for successful metric observations). No native messages, URLs, IDs or secrets are copied into diagnostics. `config` covers an unusable native client; invalid required local startup configuration prevents listening. The startup snapshot is not a live secret-file permission/rotation check. This does not certify template capacity, native timeout policy, per-instance envd readiness, checkpoint continuity or deployment authentication enforcement. Empty template catalogs remain valid for cleanup-only operation.

Prometheus counters and completion-latency histograms use fixed `role` (`adapter`/`router`), operation and result sets. The eleven operations are the seven lifecycle calls, `command`, `file`, `envd_other` and `unknown`. All `/process.Process/` RPCs (including `CloseStdin`) group as command; `/filesystem.Filesystem/` RPCs and `/files` subpaths group as file. Classification does not change forwarding permissions. Results are `success`, `auth_rejected`, `rejected`, `unavailable`, `canceled`, `internal_error`, `unsupported` (HTTP 501) and `redirect`. At most 88 operation/result combinations exist per role. Latency includes the entire forwarded stream and is recorded on completion, with bounds 0.005, 0.025, 0.1, 0.5, 2.5, 10 and 60 seconds plus infinity. No IDs, addresses, arbitrary paths/queries, keys, tokens, commands, environment, metadata or contents enter metric labels or samples. Liveness and operations requests are excluded; counters reset on process restart.

`serve` collects both planes in the same private scrape using separate bounded roles. Its existing `ServeCoLocated` and real shared router retain the single admission/drain owner. An outer supervisor coordinates the read-only operations listener: cancellation or listener failure stops all surfaces and makes readiness fail; no second stream-revocation mechanism is introduced. Split adapter/router modes retain their existing admission limitations. Observability does not make them a shared-admission deployment.

`e2b_shim_ready` reflects a successful probe within the cache TTL; it is zero before probing, after expiry or during drain. `e2b_shim_readiness_result` names the latest completed bounded result (or `unknown`/`draining`), and `e2b_shim_readiness_checked_timestamp_seconds` is zero before probing. Metrics scrapes never initiate probes.

The current metric replaces the experimental `e2b_shim_profile_info` name. `e2b_shim_candidate_pins_info` discloses source-controlled SDK/envd candidate pins only. It is deliberately separate from real version evidence: no arbitrary build/configuration values become version labels, and `expected_envd_version` does not prove a running daemon version. A real compatibility record must independently bind the adapter patch/build digest, native/runtime revisions and transport, SDK lock, observed envd binary/version, image/template/payload digests, evidence owner and acceptance results. Missing dimensions remain unverified. Local fixtures, successful build scripts and a candidate metric do not establish Gate 2 or a supported tuple.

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
| `operations_api_key` | Only with operations enabled | absent | Independent read-only secret reference; same schema as other secrets. |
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
| `E2B_SHIM_OPERATIONS_API_KEY` or `E2B_SHIM_OPERATIONS_API_KEY_FILE` | Optional `operations_api_key` |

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
