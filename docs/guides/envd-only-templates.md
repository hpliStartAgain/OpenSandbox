---
title: Build and verify an envd-only template
description: Build and verify a pinned envd-only native template in an isolated Fast Sandbox test environment.
---

# Build and verify an envd-only template

Use the optional `envd-only` action to build a native template and check that two instances can initialize envd independently. Run it on an existing, isolated Linux/amd64 KVM stack. The standard `up` action, execd templates, CA chain and verification stages keep their existing behavior.

::: warning Experimental stack
The reference stack uses the [native server prototype](https://github.com/jianpingpei/OpenSandbox/commit/48b0ead2a0d2648ba22c877383e95a00c0b3648a) and [Fast Sandbox at `96e41031`](https://github.com/opensandbox-group/fast-sandbox/commit/96e41031cb091d099ab6f15d4da5528835d065b0). The action checks the live server schema and pool status. It neither deploys the stack nor verifies its source revisions. Record the deployed versions separately. Other Fast Sandbox revisions, including a different pin in this checkout, need their own KVM verification. This test does not establish E2B SDK compatibility or Gate 1a acceptance.
:::

## Fixed recipe

| Input | Identity or behavior |
| --- | --- |
| Community source | probe-p01 artifact from `crpi-m4ebzf3qn4yixelo.cn-hangzhou.personal.cr.aliyuncs.com/jianpingpei/envd-only`, addressed by the manifest digest below |
| Linux/amd64 manifest | `sha256:8b462814d1f3a867404540f765ab29b10b7e79d335319cf25d827ca525e6ac06` |
| Image config | `sha256:92e52ecb240abc346becda680e6b5449de7185d730d75ff4801072e94f6de41e` |
| `/usr/local/bin/envd` | SHA-256 `101e86ad3841eb289c4332c58f8d756b6f3bd0e166a98554cb687b7290bf7347` |
| envd provenance | Community envd 0.8.0, associated with `e2b-dev/runtime@f32ee8a2a50052f32e3632ceb451111a98dd5104`; embedded Go 1.26.6 build information does not independently prove that revision |
| envd license | Apache-2.0, upstream [runtime license](https://github.com/e2b-dev/runtime/blob/f32ee8a2a50052f32e3632ceb451111a98dd5104/LICENSE); preserve upstream notices when mirroring the image |
| Guest entrypoint | `/usr/local/bin/envd -isnotfc -no-cgroups -verbose`, no restart wrapper |
| Guest users | envd runs as root to switch command credentials; initialization selects existing `ubuntu`, home `/home/ubuntu` |
| Write paths | Guest `/run` and `/tmp` are builder-managed tmpfs; subsequent user workloads write under `/home/ubuntu`, with private directories created as `ubuntu` and mode `0700` |
| Build readiness | `cmd://curl -fsS --max-time 2 http://127.0.0.1:49983/health` |
| Machine | 1 vCPU, 512 MiB memory, 4 GiB rootfs; readiness `warmupSeconds: 1` |
| Publication | Native format, isolated platform's `s3://bucket/prefix`; no execd or instance token in the template request |

The entrypoint flags, machine sizing and warmup value follow the [community native template CR](https://github.com/jianpingpei/OpenSandbox/blob/03b7740978a16dd505e3ef4dcb6e46bfbd562c4c/probes/p1-1-no-execd-template/evidence/live-template-cr.json). This recipe additionally bounds each curl health attempt to two seconds. Instance initialization responses and guest logs are not copied into evidence.

## Prepare the isolated environment

Use a dedicated server, namespace and pool. Its effective server configuration must select that namespace and pool and must not set `kubernetes.template_mitm_ca_secret`. The reference builder rejects CA injection when execd is disabled. The action reports this conflict and stops. Never remove the CA setting from an existing environment to run this recipe. Retain the server's normal API authentication.

Use a dedicated kind context whose name starts with `kind-`. Set `ingress.mode = "gateway"` and `ingress.gateway.route.mode = "header"` on the prototype server. Configure matching secure access signing keys on the server and gateway. The action needs the native API's `OpenSandbox-Ingress-To` header. URI and wildcard routing are unsupported.

Limit the native server and signed ingress routes to trusted management clients. The first envd `/init` has no existing instance token. This check initializes each instance once and uses read-only requests to verify access. It does not exercise initialization races or privileged operations without authentication.

Mirror the exact source manifest to a new repository whose name includes the run ID, retaining the manifest digest. For example, with an already authenticated, TLS-verified `skopeo` installation:

```bash
RUN_ID=e9-$(date -u +%Y%m%d%H%M%S)
SOURCE=crpi-m4ebzf3qn4yixelo.cn-hangzhou.personal.cr.aliyuncs.com/jianpingpei/envd-only
DIGEST=sha256:8b462814d1f3a867404540f765ab29b10b7e79d335319cf25d827ca525e6ac06
IMAGE_REPO=registry.example.test/osep0027/envd-$RUN_ID
skopeo copy --preserve-digests "docker://$SOURCE@$DIGEST" "docker://$IMAGE_REPO:source"
```

The action pulls the dedicated repository by manifest digest, checks the Linux/amd64 image configuration and hashes envd in a stopped container. The dedicated repository gives the builder its own source-image index. Pass `--dedicated-source-repository` after checking the registry destination.

On Fast Sandbox `96e41031`, `controller.sandboxtemplateBuilderPodSpec` accepts scheduling fields. The native builder reads source registry credentials through the Docker default keychain. For a private registry, configure the dedicated builder image to trust the registry's public CA and set `DOCKER_CONFIG=/etc/fast-sandbox/publish-credentials`. Add the source registry's `config.json` to the builder's dedicated S3 publication Secret alongside its S3 keys. The controller mounts that Secret read-only. Keep credentials out of image layers and supply Docker registry authentication separately on the machine running the action. If the dedicated pool uses a standard integration pool name, pass its verified Kubernetes UID with `--pool-uid`.

## Build and verify

Use Python 3.11 or later, Docker and kubectl (`E9_PYTHON` can select the interpreter). Inject `E9_NATIVE_API_KEY` through the approved credential mechanism; do not put it in arguments or evidence. Supply a local copy of the effective dedicated server TOML configuration. The action reads it without saving its contents and checks the actual template CR again for CA projection.

```bash
./scripts/fast-sandbox-env/integration-env.sh envd-only \
  --run-id "$RUN_ID" \
  --context kind-osep0027 --namespace osep0027 \
  --control-plane-namespace opensandbox-system \
  --pool osep0027-envd-pool \
  --server-url http://127.0.0.1:18080 \
  --gateway-url http://127.0.0.1:18081 \
  --server-config /operator/effective-server.toml \
  --source-image "$IMAGE_REPO@$DIGEST" \
  --publish s3://sandbox-test-artifacts/e9 \
  --publish-secret-ref osep0027-s3-publish \
  --evidence-dir "/operator/evidence/$RUN_ID" \
  --trusted-management-only --dedicated-source-repository
```

`--publish-secret-ref` is mandatory and has no default. The prototype API selects `output.publishSecretRef` from its server configuration rather than accepting it in the template request. Set `kubernetes.template_s3_publish_secret` on the dedicated server to this Secret name before running; the action verifies both the effective configuration and the actual CR. The Secret must exist in the template namespace. It is not read or written by this action.

`--publish` must equal the isolated controller's platform artifact-store root. The action reads only the `store` field of `fast-sandbox-artifact-store` in `--control-plane-namespace` and stops on a mismatch. Native builds cannot select an arbitrary subprefix of a configured platform store. Use the independently provisioned experimental store, with per-template indexes and builder-generated artifact paths, rather than changing an existing shared store.

### Select a restore mode

For a warm run, first add `--build-only` to the example command. Read `template_id` from `result.json` and add it to the dedicated pool's `spec.warmImages`, preserving other entries. Wait for the corresponding `status.warmImages` entry to report the current pool generation, `cachedFastlets == desiredFastlets > 0` and no pending or failed pulls.

Run the command again with a new run ID and a new evidence directory. Replace `--build-only` with `--existing-template <template_id> --restore-mode warm`. Keep the **original** `--source-image` repository and digest, publish destination and pool. The action checks the warm state before each allocation. It leaves the existing template and pool configuration in place.

Use `--restore-mode on-demand` in a separate run to require that the template is absent from both the configured and reported warm images. A previous pull or the first restore may already have populated the cache. To claim a cold start, collect separate node evidence of cache absence before the first allocation and a fresh pull for that instance. The second restore cannot establish a second cold start on its own.

Omitting `--restore-mode` allows any pool cache state and records `unconstrained`. A passing run in this mode makes no warm or cold claim. A build-only run cannot select a restore mode and reports `restores` as `NOT_RUN`.

### Interpret the evidence

Both URLs must use loopback management forwards. The action matches the native `f1` route to the namespace, sandbox ID and port 49983 before contacting the forwarded gateway. The gateway verifies the signature. HTTP redirects and environment proxies are disabled. There are no automatic retries for create or `/init`. Sandbox readiness retains a 30-second budget.

The action checks the live native schema before creating resources and waits for template `Succeeded`. It verifies the CR entrypoint, probe, per-template `indexKey`, publication reference and absence of execd and CA injection. The pool must report `InfraReady`, `RegistryReady`, `RuntimeReady` and `CapacityAvailable`. The action records the pool generation and template cache state without modifying the pool.

Both instances must reach native `Running` and CR `Ready`, pass `/health` on port 49983 and accept a first initialization with a fresh in-memory token. Each must report envd `0.8.0` and effective user `ubuntu` and return the pinned binary hash through an authenticated read as `ubuntu`. Each instance must return HTTP 200 for `GET /metrics` with its own token and 401 with a missing, wrong or peer token. These checks establish behavior for the two restores only. They do not scan the entire golden artifact or cover Gate 1a.

Both instances are deleted and polled until the native API returns 404 and their CRs disappear. On success the template remains for E10, with its ID and artifact digest in `result.json`. Add `--delete-template` to remove the template catalog entry and CR on success too. On failure, cleanup attempts to remove templates created by the current run. An existing template supplied for verification is retained. Cleanup discovers accepted-but-unanswered creates using the unique run metadata and checks both the API and CRs. Failure to confirm cleanup makes the run fail and preserves resource IDs for follow-up. API/CR deletion alone does not prove Fastlet/runtime or storage reclamation; those require separate operator evidence. S3 artifacts and the mirrored source image remain under the run-owned prefix/repository for explicit retention or cleanup.

`events.jsonl` records HTTP statuses, safe error codes, resource IDs and elapsed times; `result.json` records the first failing step and cleanup results. Response bodies, configuration contents, signed route headers and instance tokens are not saved. A template build failure includes its diagnostic hash so the operator can correlate the live builder/CR error without copying potentially sensitive diagnostics. Registry/S3 failures remain failures; this action does not replace them with fixtures.

In `result.json`, `restores` stays `NOT_RUN` until the first allocation attempt. It becomes `FAIL` if the run stops during restoration and `PASS` after both instances pass all checks. An existing template is marked `template_retained` only after the CR and API checks confirm it. Check `cleanup_confirmed` and the overall `result` separately. A cleanup failure fails the run even when both instances passed.

## Local disposable checks

```bash
python3 -m unittest discover -s scripts/fast-sandbox-env/tests -p 'test_envd_only.py' -v
bash -n scripts/fast-sandbox-env/integration-env.sh
```

These checks use local fake HTTP and Kubernetes objects. They do not verify KVM, registry/S3 reachability, a real envd binary, or E9 acceptance.
