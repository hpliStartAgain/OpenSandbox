# OpenSandbox E2B Shim (Development)

`components/e2b-shim` is the optional component proposed by [OSEP-0027](https://github.com/opensandbox-group/OpenSandbox/blob/main/oseps/0027-optional-e2b-compatibility.md). This README describes the current development implementation only. It stays out of the docs site until the proof of concept works end to end.

> **Local implementation only.** The lifecycle adapter supports the Gate 1a create/delete slice with private envd initialization; the thin router forwards authenticated envd traffic through native endpoints. Local unit tests use fake native and envd servers. The isolated development loop has also exercised unmodified `e2b==2.62.1` with source-built envd `f32ee8a2` and a fake native backend; see [development instructions and platform limits](DEVELOPMENT.md#isolated-real-envd-sdk-loop). Fast Sandbox and a real native lifecycle backend remain unvalidated; this is not a deployment recipe or a compatibility commitment.

Development commands and dependency guidelines: [DEVELOPMENT.md](DEVELOPMENT.md)

## Service roles

The binary has two service subcommands that share configuration and liveness handling, plus `version` (build information) and `help`:

| Subcommand | Role | Current behavior |
|---|---|---|
| `adapter` | Translate E2B lifecycle requests to the native lifecycle API | Gate 1a create/delete under `compat_prefix`, private envd initialization, `/healthz` |
| `router` | Forward E2B command and file traffic to upstream envd | Token admission, native ownership/state/endpoint resolution, streaming passthrough, `/healthz`; HTTP/1.1 and h2c |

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

Positive native state/endpoint results are cached for at most two seconds, capped by native expiration. Failures are not cached, and refresh errors fail closed. `router.Handler` implements `adapter.AdmissionController`; sharing that instance with an adapter lets `Close` invalidate its cache immediately. `Close` does not retain a denial tombstone: if subsequent native deletion fails while the instance remains `Running`, a later authenticated refresh can admit it. Separate processes converge after native deletion/state change within the cache TTL. Existing streams are not cut by invalidation; they continue until a peer disconnects or native/runtime teardown ends them, with no router-enforced lifetime bound.

The router uses `httputil.ReverseProxy.Rewrite` with immediate flushing, without full-body buffering, protocol translation, redirects, or request replay. The native endpoint supplies the upstream host/base URL and routing headers; client native routing headers and hop-by-hop headers are removed before injection. SDK selectors and `X-Access-Token` remain available to envd. Native base-path/query scope is preserved while the incoming envd path/raw query is appended. Upstream response status, end-to-end headers, body and trailers pass through unchanged.

Client access to `/envs`, `/metrics`, `/init`, `/upgrade`, `/freeze`, `/unfreeze`, `/collapse`, `/fsfreeze`, and `/fsthaw` is rejected before native queries, including normalized aliases and subpaths. These management operations come from the [pinned envd route table](https://github.com/e2b-dev/runtime/blob/f32ee8a2a50052f32e3632ceb451111a98dd5104/packages/envd/internal/api/api.gen.go#L931-L948) and [upgrade registration](https://github.com/e2b-dev/runtime/blob/f32ee8a2a50052f32e3632ceb451111a98dd5104/packages/envd/main.go#L402). Other envd methods are forwarded without an RPC whitelist; that does not establish compatibility for untested methods. Router-generated errors use value-free JSON `{ "code": <status>, "message": "<status text>" }`; each request logs only status and duration.

## Limitations

- `defaultWorkdir` is not set; the envd default applies.
- The SDK and source-built envd were tested together with a fake native backend. End-to-end verification with the native lifecycle server on KVM-backed Fast Sandbox is pending. The isolated run did not exercise the official envd release binary or native Linux/amd64 hardware.
- `/healthz` is liveness only.
- `timeout_max_seconds` is not checked against the native server.
- Template mappings are not checked against native templates.

## Experimental positive set-timeout candidate

`e2b-shim adapter --experimental-positive-timeout --config ./e2b-shim.json` explicitly enables the late-stage E15 candidate on the same adapter entrypoint. The flag defaults to false; the normal Gate 1a/1b commands leave the route at `501`. It does not enable info, list, pause, or connect. This is local fixture evidence, not Gate 2 acceptance or a supported compatibility commitment.

When enabled, `POST /sandboxes/{id}/timeout` accepts a required positive JSON integer within the profile and immutable template-revision ceiling, including 1–59 seconds. Zero remains `501`; negative, malformed, overflow, duplicate/unknown fields and above-ceiling values return `400` before renewal. The adapter requires an owned, unexpired observed `Running` instance, open admission and existing-token envd authentication (`/metrics` succeeds with the token and rejects no token); it never re-initializes envd.

The deadline is calculated once from the request attempt start, truncated down to Python server microseconds, and sent through one native `RenewExpiration` call. Fresh HTTP GETs must observe the same visible identity/state and the expected whole-second persisted expiry; the server response echo alone is insufficient. A spent whole-second deadline is rejected without granting extra time. A lost/invalid receipt remains `503` with `Should-Retry: false`, even if a later read matches. No mutation is replayed or compensated. Visible lifecycle transitions return `409`, absence/termination or an unowned object `404`, and failed/indeterminate readiness/state/backend `503`. `Pending` before renewal and `Stopping` lack enough native REST evidence to prove a known transition or termination and conservatively return `503`. After one precisely successful renewal receipt, only a `Pending` observation bound to the same ID/scope/revision/creation time/Ready transition and exact persisted expiry may converge through bounded read-only GETs. The original attempt budget and fixed expiry continue to run; pause, failure, unknown state, changed identity/deadline or a bad/lost receipt never gain this wait path. Before success, endpoint/envd/admission and a subsequent Running GET are verified again; a final Pending observation forces that verification to be repeated after convergence.

Native REST exposes no adapter-supplied UID/generation/state precondition. These checks cannot prove continuous Running state, exclude an unobserved pause/resume/reset or administrator expiration write, or prevent overwriting an administrator update between observations. A `204` confirms only the tested observed receipt/persistence conditions; it does not prove atomic Running-only renewal. The candidate must remain experimental and disabled pending the main controller's real-backend validation and scope decision. Adapter-local serialization does not fence native administrators or other adapter processes. There is no new inventory or durable retry queue.

The ordinary CLI uses its existing memory admission: after an adapter restart an existing instance is not admitted until an authorized admission mechanism restores it. A separately running router retains its existing at-most-two-second cache behavior; shortening TTL does not promise immediate transport termination or instantaneous revocation. The pinned SDK's `503` exception text suggests retry generically despite `Should-Retry: false`; configure `retries=0` and do not automatically replay this mutation. See [local verification](DEVELOPMENT.md#positive-set-timeout-fixtures).

After native renewal acceptance, failed state confirmation returns `timeout_applied_state_unconfirmed` and `Should-Retry: false`. Catch `ServiceBusyException` explicitly in Python for a 503. The deadline may already have changed. Read the current expiration before starting another operation. The raw JSON exposes a structured `error_code`. Python SDK 2.62.1 retains the stable marker `[timeout_applied_state_unconfirmed]` or `[timeout_outcome_ambiguous]` in the exception message. Both 503 outcomes use `ServiceBusyException`. A one-second request may leave only milliseconds before the persisted integer-second deadline. The SDK can receive an error after native renewal has taken effect and the sandbox has expired.
