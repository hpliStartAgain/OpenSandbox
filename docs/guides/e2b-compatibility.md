---
title: Use the E2B Python SDK with an experimental Fast Sandbox deployment
description: Configure the optional Go adapter and router for the pinned E2B SDK and verify a private command and file round trip on a prewarmed envd-only template.
---

# Use the E2B Python SDK with Fast Sandbox

This experimental fork profile serves the upstream `e2b==2.62.1` Python SDK. The adapter handles sandbox creation and deletion. The router forwards the SDK's command and file requests to envd on port 49983. Both services use the native OpenSandbox server for the identity and lifecycle of the same sandbox.

## Prepare the deployment

Use the fork’s `fix/osep0027-sdk-create-readiness` branch at `91c7b25c344f1cf4f8f346437a393eb81854746c` to build the Go shim. The template recipe is on `feat/osep0027-envd-only-template` at `cc47168f7ff84bbd7023e62b3043bb17f6705eb1`. Deploy the native server prototype `48b0ead2` with Fast Sandbox `96e41031` on Linux/amd64 with KVM. Follow the [envd-only template guide](/guides/envd-only-templates) to build the pinned envd 0.8.0 template, verify two restores and obtain its native template ID. For a hot run, confirm that the template's entry in the target pool reports all desired Fastlets cached at the current generation.

Expose the adapter and router to the SDK client. Keep the native API, ingress management routes and uninitialized sandboxes reachable only by trusted management components. During the KVM test, both SDK-facing services ran on guest loopback and the native gateway advertised the ingress forward at `127.0.0.1:18081`. If the services run in different network namespaces, configure the native gateway to advertise an address reachable by both. For external clients, provision DNS and TLS for the exposed adapter and router origins. Public DNS, wildcard host routing and external TLS require their own deployment verification.

Supply `SHIM_API_KEY`, `NATIVE_API_KEY` and `SHIM_HMAC_KEY` through the operator's credential manager. The native API key authorizes management operations. The SDK uses the adapter key. Both shim processes need the same HMAC key, key version, adapter identity and template mapping across restarts. Store environment variable references in the configuration.

```json
{
  "compat_prefix": "/compat/e2b",
  "native_api_url": "http://127.0.0.1:18080/v1",
  "adapter_id": "osep0027-lab",
  "domain": "sandbox.example.test",
  "hmac_key_version": "v1",
  "timeout_min_seconds": 60,
  "timeout_default_seconds": 300,
  "timeout_max_seconds": 3600,
  "templates": [
    {
      "template_id": "base",
      "native_template_id": "<native-template-id>",
      "revision": "base-20261203",
      "default_user": "ubuntu",
      "expected_envd_version": "0.8.0"
    }
  ],
  "adapter_api_key": {"env": "SHIM_API_KEY"},
  "native_api_key": {"env": "NATIVE_API_KEY"},
  "hmac_key": {"env": "SHIM_HMAC_KEY"}
}
```

Choose a unique mapping label such as `base-20261203` for each approved template revision and retain it while its instances exist. Operators maintain the association with the artifact digest. The shim checks label syntax and uniqueness.

Start each role as a separate process with the same configuration. In `components/e2b-shim`, run `make build` and launch the following commands in separate terminals or supervised services.

```bash
./bin/e2b-shim adapter --config ./e2b-shim.json --listen 127.0.0.1:24981
./bin/e2b-shim router --config ./e2b-shim.json --listen 127.0.0.1:24982
```

## Verify a hot template with the pinned SDK

Install `e2b==2.62.1` in a dedicated Python environment. Supply `E2B_API_KEY` through the client credential manager, using the value provisioned for the adapter. Set `E2B_CONNECTION_RETRIES=0` before starting Python. The control URL includes the compatibility prefix. The data URL is the router's origin. The tested client uses HTTP/1.1. In this pinned SDK, `E2B_API_URL`, `E2B_SANDBOX_URL` and `E2B_HTTP_VERSION` supply the same values as the explicit Python arguments below. The API and sandbox URL overrides are deprecated upstream.

```python
import os
import uuid
from e2b import Sandbox

marker = uuid.uuid4().hex
sandbox = Sandbox.create(
    template="base",
    api_key=os.environ["E2B_API_KEY"],
    api_url="http://127.0.0.1:24981/compat/e2b",
    sandbox_url="http://127.0.0.1:24982",
    http_version="1.1",
    retries=0,
    timeout=120,
    metadata={"osep0027-run": marker},
)
try:
    result = sandbox.commands.run("id -un")
    assert (result.stdout, result.stderr, result.exit_code) == ("ubuntu\n", "", 0)
    directory = "/home/ubuntu/e2b-" + marker
    created = sandbox.commands.run(f"umask 077 && mkdir {directory} && stat -c '%a %U' {directory}")
    assert (created.stdout.strip(), created.exit_code) == ("700 ubuntu", 0)
    path = directory + "/roundtrip.txt"
    sandbox.files.write(path, marker)
    assert sandbox.files.read(path) == marker
finally:
    assert sandbox.kill()
```

Verify cleanup through the native API and the sandbox CR. Record the sandbox ID and CR UID while the instance exists. After deletion, wait for native GET to return 404 and the CR to disappear. The Firecracker runtime uses the CR UID for its state directory and a truncated UID for the jail. Record the observed removal of those resources separately. A create timeout may leave the client without an ID. In that case correlate the unique metadata marker with the native allocation before deciding whether cleanup completed.

## Tested operations

The measurements use fork shim `91c7b25c3`, native server `48b0ead2`, Fast Sandbox `96e41031`, SDK 2.62.1 and envd 0.8.0. The observed Firecracker version was 1.17.0 and the sandbox kernel reported 6.18.36+. The two listeners ran in separate processes. Current Gate 1a verdict is **FAIL** for this tuple. The recorded binary and artifact digests identify the runs. [Machine-readable KVM evidence](/evidence/osep-0027/gate-1a-kvm.json)

| Operation | Result | Observation |
| --- | --- | --- |
| Create a prewarmed sandbox | PASS | The committed binary returned an instance in 1.370 s. The native read projection reported Running before the first command. |
| Run a command and use private files | PASS | Stdout, stderr and exit code matched. A 47-byte write/read round trip succeeded in a directory owned by ubuntu with mode 0700. |
| Create an uncached sandbox | FAIL | The equivalent pre-commit patch on the same baseline returned 503 in 30.165 s. The native object and its runtime directories disappeared. Command and file operations did not run in this case. |
| Two SDK clients read their own private files | PASS | Two live instances held independent contents at the same path. On each instance, missing, incorrect and other-instance credentials returned 401. |
| Restart only the adapter | PASS | The existing SDK clients read their original files. The native IDs and CR UIDs matched across the restart. |
| Omit create timeout or set it to 60 seconds | PASS | The observed native intervals were 300 and 60 seconds respectively. Raw null, non-integer and out-of-range durations returned 400. |
| Delete a sandbox and repeat deletion | PASS | The first SDK kill succeeded. After native API 404 and CR removal, the second returned False. The hot milestone also verified removal of its VMM and runtime directories. |
| End a live command stream before kill returns | FAIL | The SDK received its command’s stdout marker. Kill returned True while the stream remained open ten seconds later. |
| End a live command stream after native administrator deletion | FAIL | New requests saw 503 and then 404. The existing command stream was still open ten seconds after the delete. |
| Trusted loopback TLS on both SDK origins | PASS | Both peers negotiated TLS 1.3 with IP SAN verification. The SDK created a sandbox using a trailing slash, preserved stdout and stderr on exit 23 and raised its command timeout exception. |
| Binary and text file operations over TLS | PASS | A 1 MiB binary round trip preserved its digest. A text overwrite was readable and a missing path raised FileNotFoundException. |
| File read permission | FAIL | The SDK default read of the test user’s mode-000 file did not report the expected permission error. |
| Observe native expiry and native response loss | PASS | Expiration stopped the VM and removed its runtime directories. The native API retained a Terminated record until explicit deletion. Dropping native create or delete replies produced an SDK error with one native mutation per call. |
| Rejection of disabled lifecycle operations | PASS | On a live instance the profile returned 501 for pause, connect, info, list and set-timeout. Invalid create timeouts, an idempotency key and an unsupported network option returned 400. |
| Public DNS/TLS, wildcard routing, signed direct-file URLs and successful SDK pause/connect | NOT_RUN | The tested SDK origins were private. Successful pause and connect require Gate 1b evidence. |

A separate fork build at `a89203cae` offers a single-replica `serve` command. Build that commit and run `e2b-shim serve --config ./e2b-shim.json --listen 127.0.0.1:24981 --router-listen 127.0.0.1:24982` to share stream admission between the two listeners. SDK kill closed the active stream in 0.016 s and returned True after 0.035 s. Native deletion closed a second stream in 1.618 s. A third instance remained Running after a full serve restart, but its file request returned 503. The restart case failed. Each active stream also generates periodic native observations. Capacity under concurrent load remains unverified. [Single-replica fork commit](https://github.com/hpliStartAgain/OpenSandbox/commit/a89203caee32cd42ad519f16e6b0d9482ba85627)

The baseline `483665126` includes gateway correction `445177cb`. On that baseline, SDK create succeeded while the native GET still reported Pending and the first command received 503. The committed shim waits for the same native ID to reach Running. [Readiness fix](https://github.com/hpliStartAgain/OpenSandbox/commit/91c7b25c344f1cf4f8f346437a393eb81854746c)

Keep the operator-managed HMAC key and its version stable for running instances. Drain and recreate instances before replacing that key. The fixed router entrypoint depends on the pinned SDK’s deprecated sandbox URL override. Record a new version tuple and repeat the matrix before upgrading.

See the [rollout and rollback procedure](/guides/e2b-compatibility-rollout) for the later KVM evidence and remaining release conditions.
