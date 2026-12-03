---
title: Experimental E2B native expiration helpers
description: Conditional expiration receipts and the unsupported resume proof boundary of the fork prototype.
---

# Experimental E2B native expiration helpers

This increment extends the [native lifecycle prototype](/guides/e2b-native-prototype) under the existing authenticated tenant boundary. To enable conditional expiration, set both `e2b_lifecycle_prototype_enabled` and `e2b_expiration_prototype_enabled` to `true` in the independent server’s `[kubernetes]` configuration. Both settings default to `false`. Upgrading a pause-only deployment preserves its existing capabilities. The expiration and resume helper routes return HTTP 404 until the operator enables the second setting.

`POST /v1/internal/e2b/sandboxes/{sandboxId}/expiration` accepts `namespace`, `uid`, `generation`, `state`, `expectedExpiresAt`, `expiresAt`, and a `checkpointIdentity` for Paused objects. The target is a fixed, future, whole-second absolute deadline, never recomputed or rounded by the helper. A Running target must strictly extend the existing deadline. A Paused target requires a complete release precondition and the same authoritative opaque checkpoint, and may shorten the old deadline. A single native UID/generation CAS is followed by authoritative identity, state, expiration and checkpoint readback. A `200` receipt proves expiration submission, not runtime restoration.

Updating a Paused object's expiration advances metadata generation while its earlier Suspended condition may retain the old release generation. V1's strict release rule is preserved. This increment only attributes its own single expiration mutation using the verified preimage and readback; it does not turn an old condition into proof for arbitrary later spec changes.

`POST /v1/internal/e2b/sandboxes/{sandboxId}/resume` validates the same identity, generation, fixed expiration and opaque checkpoint preconditions, then returns `503 E2B_PROTOTYPE_RESUME_LINEAGE_UNAVAILABLE` without a native resume call. The pinned backend clears the checkpoint at Ready and exposes no actual restored-source identity. The requested checkpoint or an echoed annotation cannot prove the actual result. Paused connect remains unsupported pending authoritative native restore-source evidence.

Conflicts, dependency errors and unknown mutation results fail closed with `Should-Retry: false`. Do not replay a lost mutation response. Expiration/deletion checks are not atomic at native commit, and native administrators remain unfenced. This fork increment still requires independent deployment and real backend/SDK acceptance.
