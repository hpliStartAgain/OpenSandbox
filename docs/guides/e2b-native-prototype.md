---
title: Experimental E2B native lifecycle prototype
description: Opt-in fork-only authoritative observations and conditional pause receipts behind existing lifecycle authentication.
---

# Experimental E2B native lifecycle prototype

This fork-only prototype adds private lifecycle helpers for an E2B adapter. Existing lifecycle calls keep their behavior. The helpers are excluded from OpenAPI and disabled by default. They do not establish E2B compatibility or KVM acceptance.

On an independent native server deployment, enable:

```toml
[kubernetes]
e2b_lifecycle_prototype_enabled = true
```

Use the server's existing `OPEN-SANDBOX-API-KEY` authentication. Anonymous server mode cannot use these helpers. A verified tenant is restricted to its namespace; single-tenant mode uses the configured Kubernetes namespace. There is no cross-namespace fallback, new credential, listener, RBAC grant or arbitrary upstream URL.

- `GET /v1/internal/e2b/sandboxes/{sandboxId}/pause-state` reads one authoritative object without an informer cache. Its versioned response contains identity, generation, expiration, projected state, five reserved E2B ownership labels and an opaque checkpoint identity. It contains no artifact address, native routing credential or backend error message.
- `POST /v1/internal/e2b/sandboxes/{sandboxId}/pause` accepts exactly `namespace`, `uid` and positive integer `generation`. After a single conditional native pause and authoritative readback, a `200` receipt contains `protocol`, `sandboxId`, `namespace`, `uid`, `preGeneration` and committed `generation`. This confirms submission, not pause completion. The adapter must separately drain its data plane and observe the exact committed generation with `released=true` and a checkpoint identity.

Disabled or absent objects return `404`; malformed inputs return `400`; unsatisfied preconditions return `412`; dependency failures, conflicts and unknown mutation outcomes return `503` with `Should-Retry: false`. No response is an E2B already-paused `409`. Do not replay a mutation after a lost response.

The native CAS fences UID and generation. Expiration/deletion are checked before submission and after it, but the pinned native backend has no atomic expiration/deletion-at-commit condition. A failed readback can follow a committed mutation. An observation is a point-in-time result; native administrators remain able to change state afterward. The checkpoint identity fingerprints the complete authoritative checkpoint tuple without reverse-engineering its internal ID algorithm or reading the artifact store. Fast Sandbox records the manifest SHA-256 as 64 lowercase hexadecimal digits. The helper uses the same canonical digest in the fingerprint for both the native spelling and the existing `sha256:` spelling.

Resume and expiration helpers are not included. Deploy and validate this prototype independently; retain the original server for existing experiments.
