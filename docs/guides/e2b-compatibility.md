---
title: Try the experimental E2B Python SDK profile
description: Build the pinned single-process test shim for an isolated envd-only Fast Sandbox lab and understand its measured limits.
---

# Try the experimental E2B Python SDK profile

The optional Go shim lets an unmodified official `e2b==2.62.1` client create a Fast Sandbox, use envd commands and files, and request deletion in a private lab. Both jobs in the December 27 hosted KVM run failed the complete Gate 1a suite. The December 30 attempt was cancelled before reporting results. This profile has no supported release or compatibility commitment. Track design decisions and contributors in [OSEP-0027](https://github.com/opensandbox-group/OpenSandbox/blob/main/oseps/0027-optional-e2b-compatibility.md) and [issue #2839](https://github.com/opensandbox-group/OpenSandbox/issues/2839).

## Prepare an isolated lab

Use an exclusively owned Linux/amd64 machine with working KVM and TUN, cgroup v2, Docker, an XFS reflink state filesystem, sufficient disk space and access to the pinned source and image registries. The December 27 [warm](https://github.com/hpliStartAgain/OpenSandbox/actions/runs/52074261727/job/161015887771) and [cold](https://github.com/hpliStartAgain/OpenSandbox/actions/runs/52074261727/job/161015888023) setup logs identify separate fresh Ubuntu 24.04.5 runners with four CPUs, kernel `7.0.0-1020-azure` and Firecracker `1.16.1`. Follow the pinned [hosted lab instructions](https://github.com/hpliStartAgain/OpenSandbox/blob/858ee27aaae831476140bb003a50b777f281885a/.github/scripts/osep0027/README.md) for provisioning. Those scripts modify a disposable runner and must run only in their guarded GitHub-hosted workflow.

For an existing private lab, first deploy the native server prototype and Fast Sandbox versions in the table below. Prepare a READY envd-only template using the pinned [template recipe](https://github.com/hpliStartAgain/OpenSandbox/blob/33202e5c5cd44eeea51b658325beae36cc0c4fed/scripts/fast-sandbox-env/envd-only.py) and obtain its native template ID. Keep the native server at `http://127.0.0.1:18080/v1` and its advertised ingress endpoint reachable by the shim. The test entry point requires that exact native host and path form with an explicit port. It binds both SDK listeners to IPv4 loopback. Both native and shim readiness budgets were 30 seconds in the hosted run.

For a warm run, confirm the pool's current generation reports the template cached on all desired Fastlets, verify two restores with independent authentication, and match the node cache manifest to the built template digest. A cold run starts with an empty pool cache and no sandbox allocation. Subsequent creates in that job cannot establish a cold-first-create result.

Keep the native API, ingress management paths, guest envd port `49983` and uninitialized guests accessible only to trusted management components. This experiment assumes one trusted administrative scope and one shim process. `default_user` selects the default command and file user. A client holding a sandbox token can still explicitly request another guest user, including root.

## Build the pinned test entry point

The formal entry point at `components/e2b-shim/main.go` on upstream `main` at `ebd63bef2f00903a5fb2655578b23d601ed850b8` serves health checks only. Build the fork's `tests/gate1a` entry point for this experiment. It shares adapter and router admission in one process.

```bash
git clone --no-checkout https://github.com/hpliStartAgain/OpenSandbox.git e2b-lab-src
git -C e2b-lab-src checkout --detach 7ab2ee694ce272b2d8761e66e156f5d691d5bcdd
cd e2b-lab-src/components/e2b-shim
test "$(go env GOVERSION)" = go1.26.11 || exit 1
mkdir -p bin
CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o ./bin/e2b-lab ./tests/gate1a
sha256sum ./bin/e2b-lab
```

Supply `E10_ADAPTER_KEY`, `E10_NATIVE_API_KEY` and `E10_HMAC_KEY` through the lab credential manager. The SDK uses the adapter key. The native key authorizes native administration. Provision a cryptographically random HMAC key. The pinned Go loader requires a nonempty value and imposes no minimum byte length. Keep the HMAC key, `hmac_key_version`, `adapter_id` and template revision stable while instances exist. The test entry point accepts only these three environment references and ignores ambient `E2B_SHIM_*` overrides.

Save the following as `shim.json`, replacing the native template ID with the READY template from this lab. The template ID must be nonempty and contain no whitespace or control characters. Keep this file and service logs private. The file contains references to credentials. This manual configuration uses its own adapter identity and credentials. The hosted verifier generated fresh identities, secrets and template IDs for each job, so the sample is a smoke-check configuration outside the recorded acceptance tuple.

```json
{
  "compat_prefix": "/compat/e2b",
  "native_api_url": "http://127.0.0.1:18080/v1",
  "adapter_id": "osep0027-lab",
  "domain": "osep0027.invalid",
  "hmac_key_version": "v1",
  "timeout_default_seconds": 300,
  "timeout_min_seconds": 60,
  "timeout_max_seconds": 3600,
  "templates": [{
    "template_id": "base",
    "native_template_id": "REPLACE_WITH_READY_NATIVE_TEMPLATE_ID",
    "revision": "e10",
    "default_user": "ubuntu",
    "expected_envd_version": "0.8.0"
  }],
  "adapter_api_key": {"env": "E10_ADAPTER_KEY"},
  "native_api_key": {"env": "E10_NATIVE_API_KEY"},
  "hmac_key": {"env": "E10_HMAC_KEY"}
}
```

Start the service in the foreground or under the lab's supervisor. Both ports must be distinct and free. `/healthz` reports liveness and provides no SDK compatibility result.

```bash
./bin/e2b-lab serve --config ./shim.json \
  --listen 127.0.0.1:18084 --router-listen 127.0.0.1:18085
```

The configured default lifetime is 300 seconds, minimum 60 and profile maximum 3600. Values outside the accepted range are rejected. Confirm that any native server ceiling covers the selected profile. Sandbox lifetime, SDK `request_timeout`, command timeout, readiness and proxy idle timeout are separate limits. Raising the SDK timeout alone does not extend readiness or the sandbox lifetime. Preserve each allocated native sandbox ID verbatim as its SDK sandbox ID. The pinned adapter and native client reject empty IDs, `.` and `..`, path separators, `?`, `#`, whitespace and control characters. They impose no separate 63-character sandbox ID limit.

## Run a private SDK smoke check

Use Python `3.12.16` and a dedicated virtual environment. For acceptance evidence, use the hosted [hash-locked installer and 27-wheel lock](https://github.com/hpliStartAgain/OpenSandbox/tree/4cdd4fdd3da612acb27de9d674116723753abd2b/.github/scripts), retain installation receipts and verify the installed official SDK source. This minimal install is suitable for a manual smoke check and does not reproduce those dependency receipts.

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install 'e2b==2.62.1'
export E2B_CONNECTION_RETRIES=0
```

Run this code with `.venv/bin/python` in the same network namespace as the shim. Use a trusted terminal and retain the printed run marker in the private lab record until cleanup is confirmed. The API URL includes the compatibility prefix. The sandbox URL is the router origin. The pinned SDK's endpoint overrides are deprecated upstream, so retain and retest the complete tuple before upgrading.

```python
import os
import uuid
from e2b import Sandbox

marker = uuid.uuid4().hex
print(f"osep0027-run={marker}", flush=True)
sandbox = Sandbox.create(
    template="base",
    api_key=os.environ["E10_ADAPTER_KEY"],
    api_url="http://127.0.0.1:18084/compat/e2b",
    sandbox_url="http://127.0.0.1:18085",
    http_version="1.1",
    retries=0,
    request_timeout=60,
    metadata={"osep0027-run": marker},
)
try:
    result = sandbox.commands.run("printf 'e10-first\\n'; id -un")
    if (result.stdout, result.stderr, result.exit_code) != ("e10-first\nubuntu\n", "", 0):
        raise RuntimeError("command smoke check failed")
    directory = "/home/ubuntu/e2b-" + marker
    created = sandbox.commands.run(f"umask 077 && mkdir {directory} && stat -c '%a %U' {directory}")
    if (created.stdout.strip(), created.exit_code) != ("700 ubuntu", 0):
        raise RuntimeError("private directory smoke check failed")
    path = directory + "/roundtrip.txt"
    sandbox.files.write(path, marker)
    if sandbox.files.read(path) != marker:
        raise RuntimeError("file smoke check failed")
finally:
    killed = sandbox.kill()
    if killed is not True:
        raise RuntimeError("SDK kill was not accepted")
```

The hosted profile uses HTTP/1.1 with both SDK request and connection retries disabled. A timed-out create can have an unknown mutation outcome and no SDK-visible ID. If create fails before returning a sandbox object, the cleanup block cannot run. Use the retained `osep0027-run` marker to locate candidates through the trusted native API. Before deleting anything, verify the marker on the individual native record along with the configured `e2b-shim-adapter`, template revision and creation window. If ownership remains unclear, keep the record for operator reconciliation. An empty list alone cannot prove no allocation occurred. Do not replay the create request.

External clients require operator-provided DNS, trusted certificates and TLS termination for both origins, forwarding to the loopback listeners. The router accepts the SDK's sandbox ID and port headers, and its hostname selector uses `<port>-<sandbox-id>.<domain>`. Verify the chosen selector, hostname, certificate identity, forwarding headers and stream timeouts independently. The hosted run used private loopback HTTP and provides no deployed DNS/TLS evidence. Never expose uninitialized envd directly or disable certificate verification to obtain a passing result.

## Check the recorded version and operation matrix

[Hosted run 52074261727](https://github.com/hpliStartAgain/OpenSandbox/actions/runs/52074261727) ran on 2026-12-27. Its `lab.json` records the pins, binary digests, cache state and cleanup. Each `gate/summary.json` records 95 per-case verdicts. The [case matrix](/evidence/osep-0027/gate1a-cases.csv) preserves each job's verdicts and case durations. Blank durations indicate unavailable measurements. The [job records](/evidence/osep-0027/gate1a-jobs.json) include the public lab data, summary metadata and SHA-256 digests for both archives. The case counts were checked against the published summaries. The private runner reports were unavailable for independent review. The following tuple identifies those two jobs.

| Component | Recorded revision or version |
| --- | --- |
| Integration stack / Fast Sandbox / native server prototype | `91c7b25c344f1cf4f8f346437a393eb81854746c` / `96e41031cb091d099ab6f15d4da5528835d065b0` / `48b0ead2a0d2648ba22c877383e95a00c0b3648a` |
| Template check / test shim | `33202e5c5cd44eeea51b658325beae36cc0c4fed` / `7ab2ee694ce272b2d8761e66e156f5d691d5bcdd` |
| Verifier / evidence module / installer | `6e676d8e929cb2dc80676f1c910b91a93bb7f027` / `648806d085347d8be810bb969ab90a974b67d8fd` / `4cdd4fdd3da612acb27de9d674116723753abd2b` |
| Hosted workflow | `858ee27aaae831476140bb003a50b777f281885a` |
| Python / official SDK / envd | `3.12.16` / `2.62.1` / `0.8.0` from `f32ee8a2a50052f32e3632ceb451111a98dd5104` |
| Shim SHA-256 | `1e8d899b21fc3cd68c00a68622c7545d54845cda4c9213829625d615bea29212` |
| Actual guest envd SHA-256 | `101e86ad3841eb289c4332c58f8d756b6f3bd0e166a98554cb687b7290bf7347` |
| Guest source image digest | `sha256:8b462814d1f3a867404540f765ab29b10b7e79d335319cf25d827ca525e6ac06` |
| Warm / cold template manifest SHA-256 | `4c7d927579e1daebf6286ec8ec80c9a6f3b4ba83f0a93f14555e818b0cd8658b` / `7a029472e1cb6462889bd98f2fe0c20731e48b06596a824b5a9874234428b8f5` |

The earlier E8b Linux/amd64 envd binary had SHA-256 `2d4afdd91fee4fbb5c2de528e7d3488fd3ad33a89fc85f32feda98a06459c5a5`. It differs from the hosted guest binary above. A common version or source revision does not make the two artifacts interchangeable evidence.

| Operation or gate | Warm job | Cold job |
| --- | --- | --- |
| Complete Gate 1a | **FAIL**, 51 PASS / 1 FAIL / 43 NOT_RUN | **FAIL**, 47 PASS / 4 FAIL / 44 NOT_RUN |
| First SDK create → command → private file write/read → kill → native/runtime cleanup | PASS, create 1.256 s, complete loop 3.044 s | FAIL, create returned HTTP 503 `ServiceBusyException` after 30.405 s, dependent command/file/kill steps unrun |
| First-loop command and file | Two stdout lines `e10-first` and `ubuntu`, exit 0, 39 bytes preserved in an ubuntu-owned 0700 directory | NOT_RUN |
| SDK kill route denial, synchronous stream close and resource release | PASS | PASS in later independent allocations |
| Native administrator deletion, stream close and resource release | PASS | PASS |
| New request after native deletion (`native-delete-route`) | FAIL at 0.027 s | FAIL at 0.022 s |
| Expiry stream close | PASS | FAIL, close check elapsed 0.000 s |
| Raw default create | PASS | FAIL at 30.969 s, first response code absent from the public summary |
| All T3 SDK TLS/data-plane cases | 18 NOT_RUN | 18 NOT_RUN |
| Two-instance isolation and missing/wrong/other-instance token denial | PASS | PASS |
| SDK pause/connect positive workflow and Gate 1b continuity | NOT_RUN | NOT_RUN |
| Operator sandbox cleanup and hosted teardown checks | PASS | PASS |

The warm pool was prewarmed at generation 2 with a matching manifest. The cold pool had no cached manifest at generation 1 before its first create. First-loop cleanup required native record, CR, runtime-directory and Firecracker absence within 60 seconds. The public artifacts do not give a separate first-loop release latency. They also do not give the first response code for either `native-delete-route` failure. An early route failure cannot be described as a five-second convergence timeout.

The installer did not collect 32 cases. Missing TLS configuration left nine additional cases unrun, and the trailing-prefix case and external receipts added one each. These 43 unavailable cases remain in both denominators. The cold job also skipped `path-families` after its prerequisite failed. T4 has only 2 of 14 cases passing, with golden-credential auditing unrun. Later successful creates in the cold job do not repair its first-create failure.

Upstream has merged E1–E4, E6 and the E7 default-user change. Router PR [#4092](https://github.com/opensandbox-group/OpenSandbox/pull/4092) and timing PR [#4087](https://github.com/opensandbox-group/OpenSandbox/pull/4087) were still open at the 2026-12-30 handoff. Their newer code is outside this run's pinned tuple. Earlier December fork guides, lifecycle prototypes and TLS experiments are historical development results. SDK pause/connect, info, list and timeout changes in this test profile still return `501`. Full compatibility, a framework pass and a supported release require their own complete evidence and maintainer decisions.

### Interrupted diagnostic run on December 30

[Run 52642491549](https://github.com/hpliStartAgain/OpenSandbox/actions/runs/52642491549) used [hosted revision `52aa41961`](https://github.com/hpliStartAgain/OpenSandbox/commit/52aa41961d419c6ba333b692728f6d9860537d6d) and [verifier `c8ecc61e6`](https://github.com/hpliStartAgain/OpenSandbox/commit/c8ecc61e6e54e38108c7f006cee0bc72ad9eeccc) with the other source pins unchanged. The [warm job](https://github.com/hpliStartAgain/OpenSandbox/actions/runs/52642491549/job/162907486244) stopped during template preparation. The [cold job](https://github.com/hpliStartAgain/OpenSandbox/actions/runs/52642491549/job/162907486526) reached SDK verification. Both runners received a shutdown signal and exited the lab step with code 143. GitHub marked both jobs cancelled and skipped teardown and artifact publication. No case verdict, first response code, release time or cleanup confirmation is available for this attempt. The matrix above covers December 27 only.

## Stop, remove or roll back the lab

Before stopping the shim, stop new allocations and clean up its run-correlated sandboxes through SDK kill or trusted native administration. Verify native state, CR removal, runtime directories and Firecracker processes separately. A successful delete response alone does not establish physical release. Keep the native administrative path available when the shim is unhealthy or a create result is unknown.

Send SIGTERM to the supervised test shim after cleanup. To resume the same experimental revision, restore the matching binary, configuration, template mapping and HMAC key before serving existing instances. Changing the HMAC key does not change tokens already installed in guests. Drain and recreate instances before replacing that key or template artifact. Disable the optional listener and its forwarding configuration to remove compatibility access while retaining native OpenSandbox administration.

The hosted workflow requests cleanup with `if: always()`. On the same still-running job it invokes `python -IB .github/scripts/osep0027/hosted.py clean hot` or `clean cold` with the original job environment. It checks container removal, XFS unmount and restoration of the inotify limit. Forced cancellation can prevent cleanup evidence. Save the bounded artifacts before the seven-day retention expires, confirm the job's cleanup result, and dispose of the runner. For a separately provisioned private lab, use its own deployment teardown after verifying owned sandbox cleanup. Do not run the hosted provisioning or cleanup scripts against a shared host.
