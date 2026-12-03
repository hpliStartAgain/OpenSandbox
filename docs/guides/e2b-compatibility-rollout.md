---
title: Experimental E2B profile rollout
description: Tested fork combinations, operator rollback procedure, and open release conditions for OSEP-0027.
---

# Experimental E2B profile rollout

The December 3, 2026 fork experiment has a **no-go recommendation for advertising compatibility**. Gate 1a has observed failures and outstanding cases. Gate 1b lacks a working SDK pause/connect path on the tested native server. Gate 2 remains incomplete. Maintainers own the Gate 3 decision. The [deployment guide](/guides/e2b-compatibility) describes the ordinary client configuration. The [receipt index](/evidence/osep-0027/release-inputs.json) records available binary identities and hashes of operator-retained evidence. Each row describes the build and run indexed here. Later fork candidates have separate field records.

| Tested combination | Result | What operators can rely on from this run |
| --- | --- | --- |
| Readiness fix `91c7b25c3`, separate adapter and router, hot template, trusted TLS | FAIL overall | The run recorded 59 PASS, 3 FAIL and 33 NOT_RUN across 90 contract cases and five tool checks. A scoped create returned 201 and a non-v2 delete returned 204 for the same ID. SDK kill returned before stream closure, and both the SDK-delete and native-delete streams missed the observation deadline. All 11 test allocations were reclaimed. |
| Readiness patch, independently uncached template | FAIL | Create returned 503 after 30.165 s. Native resources were reclaimed. The client never received an instance for command, file or kill checks. |
| Single replica `a89203cae`, shared admission in `serve` | PASS for stream closure, FAIL for whole-process restart | The SDK observed stream interruption on kill, native deletion and expiry. After a full restart, the existing Running instance could not serve its previous file. |
| Split adapter/router with experimental IPC, on `a89203cae` | PASS for adapter-only restart | The replacement adapter could close the existing stream. Router restart continuity remains unavailable on this candidate. |
| Native server `48b0ead2`, Fast Sandbox `96e41031`, two kind nodes in one Linux guest | FAIL on first read, PASS after convergence | Native resume restored the same ID/UID on the second node. The first gateway read timed out. After the route credential/cache window elapsed naturally, the original gateway and envd token read the same PID, process start ticks, memory nonce and file. SDK pause/connect and cross-physical-host continuity are NOT_RUN. |
| Experimental info and timeout candidates | Partial | On two ordinarily created instances from the first info candidate, info returned 501. After a separate operator supplied measured per-instance evidence, both returned the expected CPU, memory, disk and envd version. An experimental renewal candidate passed 59, 180 and 1 seconds on the same UID. Concurrent administrator mutation remains NOT_RUN. |
| Framework example, `a89203cae` | Command PASS on both runs, native reclamation FAIL then PASS | Deep Agents 0.7.44 and langchain-e2b 0.0.7 ran a fixed arithmetic command through the official E2B SDK 2.62.1. The first run lacked an observed UID and failed the reclamation check. Operator cleanup found one remaining owned sandbox and completed cleanup. The repeat recorded the UID, command result, successful SDK kill and native resource reclamation. Operator cleanup found zero remaining sandboxes on that run. Maintainer selection of the I3 scenario remains open. |
| Offline SDK environment and manual CI | PASS for Linux preparation, NOT_RUN for the hosted job | A Linux/amd64 CPython 3.12.3 environment prepared the fixed SDK and its dependencies from the local wheelhouse. A GitHub Actions execution requires its own receipt. |

The file-permission assertion on the separate private-TLS sample also failed. Keep that result alongside the TLS command/file successes. Earlier independent reviews and field snapshots refer to different builds and execution modes. Evaluate any proposed default against one deployable combination.

## Upgrade, drain and rollback

This procedure changes the shim binary, process topology, template mapping and HMAC configuration. Before opening the restored allocation path, compare the native server, gateway, Fast Sandbox images, template artifact, envd and SDK identities with the saved values. A difference requires separate validation of the affected component.

1. Record the current shim binary, native server and gateway revisions, Fast Sandbox image IDs, immutable template artifact, envd binary, SDK wheel and dependency lock. Retain the existing adapter identity, mapping revisions, protected configuration and HMAC key version for rollback. Store key material in the operator's secret store.
2. Prepare the next binary and template mapping on a private entrypoint. Validate the new tuple with a disposable instance, including an ordinary command, file access and native cleanup. Preserve the old mapping for every remaining instance created under it. Changes to the SDK endpoint overrides, transport, template, envd, or native server require fresh evidence.
3. For a topology or HMAC change, stop new creates on the old allocation path. Finish or explicitly terminate owned workloads. Check accepted deletes, fresh native state, CR removal and runtime release. Keep ownership and deadline records for ambiguous requests; observe finite-TTL cleanup. Resolve all outstanding instances before retiring the old key. A new HMAC secret cannot update tokens already installed in running guests.
4. Activate the new tuple for new creates. Check the actual running binary and image identities, readiness, authenticated SDK traffic, native administration and cleanup. On failure, close the new allocation path, drain its owned instances, and restore the saved binary, mapping, secret references, key version and listeners. Verify a fresh instance on the restored tuple. Operators with live instances must preserve their original service path until drain completes.

The three field receipts record a separate-process baseline with key version v1, an upgrade to shared admission with v2, and a rollback to the original binary and v1. Each record identifies a distinct sandbox ID and UID, the shim binary hash, zero owned objects remaining, and stopped shim processes. One controlled client ran the three phases sequentially on one node, with one sandbox and one aggregate drain result per phase. Multi-node rollout, concurrent clients, competing operators, live key rotation, uninterrupted migration and backend or SDK upgrades remain untested.

## Owners and deprecation

| Responsibility | Proposed responsibility and current evidence holder |
| --- | --- |
| Shim, deployment profile, evidence matrix and safe rollback | Fork implementer and deploying operator. Publish an exact tuple and per-operation result for each advertised profile. |
| Python SDK contract fixtures | The fork integrator retains the local fixture results. Upstream contributors can opt in to maintaining the shared SDK suite during Gate 0. |
| Native envd-only lifecycle | The fork prototype author retains the current implementation evidence. Upstream lifecycle ownership awaits maintainer confirmation. Authenticated pause receipts, instance/checkpoint identity and conditional renewal still need an agreed integration path. |
| Framework selection and support status | Framework contributors and OSEP maintainers. The fork example covers one fixed scenario. |
| Production support, removal and Gate 3 | Upstream maintainers. Publish the supported tuple, owners, limitations, deprecation notice and migration or drain instructions before changing an advertised default. |

When an SDK release changes or removes a deprecated endpoint override, keep the tested SDK version available while assessing its replacement. Test the replacement against a new tuple and retain the old tuple through the announced migration period. Withdraw a tuple when its owner can no longer reproduce the required behavior or maintain its dependencies. This experiment establishes no support window.
