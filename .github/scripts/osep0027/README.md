# Hosted KVM check for OSEP-0027

The [hosted workflow](../../workflows/e2b-hosted-kvm.yml) accepts only the owner account on `hpliStartAgain/OpenSandbox` branch `ci/osep0027-e10d-hosted-kvm`. Check [Actions](https://github.com/hpliStartAgain/OpenSandbox/actions?query=branch%3Aci%2Fosep0027-e10d-hosted-kvm) after pushing. If no run appears, select **Fast Sandbox Integration Tests**, choose **Run workflow** and select that exact branch. The equivalent CLI command is

```bash
gh workflow run fast-sandbox-test.yml --repo hpliStartAgain/OpenSandbox --ref ci/osep0027-e10d-hosted-kvm
```

The [manual entry point](../../workflows/fast-sandbox-test.yml) uses the workflow name already registered on the fork's default branch. On the dedicated branch it calls the hosted workflow at the same commit and skips the self-hosted jobs. The lab accepts no dispatch inputs or inherited secrets. Selecting a different branch can run the ordinary self-hosted tests. The hosted lab has no pull request trigger. Re-running a job creates a new machine.

Each job uses a new standard Ubuntu 24.04 x64 runner. Nested virtualization is [experimental on GitHub-hosted runners](https://docs.github.com/en/actions/concepts/runners/github-hosted-runners). The runner account must be able to create a KVM VM. If needed, the job grants just that account access to the device on the disposable runner. It also requires TUN, XFS reflink, cgroup v2, Docker, sudo, at least 20 GiB free and public access to source and image registries. Insufficient resources stop the job. Never run the provisioning scripts on a workstation or shared host.

## What runs

[hosted.py](hosted.py) pins the source revisions. The lab follows the [community single-node experiment](https://github.com/lilong555/fast-sandbox/actions/runs/51899861695) with the 91c7b25c integration harness, 96e41031 Fast Sandbox runtime, 48b0ead2 native server and a digest-pinned envd-only image. The job exports a disposable copy, builds the native components without OverlayBD, supplies the verified image as a builder tar and leaves the template MITM CA unset for this prototype. The pool's separate egress CA check remains enabled. The ordinary CLI template, node-agent and echo endpoint are outside this check.

The job verifies the saved tar's image configuration against the pinned source before the builder consumes it. It records the tar hash and the running Kind and RustFS image IDs. The builder relies on the supplied tar. It does not independently compare every layer with the registry. Some upstream downloads, base images and tools still use mutable URLs or tags. The experiment cannot establish a reproducible supply chain.

Both jobs use a fresh single-node Kind cluster, local RustFS, the signed ingress gateway and the reviewed single-process Go [test entry point](https://github.com/hpliStartAgain/OpenSandbox/tree/7ab2ee694ce272b2d8761e66e156f5d691d5bcdd/components/e2b-shim/tests/gate1a). The control and data listeners use loopback HTTP. The installer downloads only the 27 hash-locked wheels and installs them offline in a new CPython 3.12.16 virtual environment. The SDK is unmodified e2b 2.62.1. Both SDK retry layers are off. The native FastPath wait and the shim readiness poll each have a 30-second budget. Check `create_elapsed_s` separately for the SDK call duration.

The disposable pool uses four slots on one Fastlet so the restart sandbox, both authorization sandboxes and a lifecycle probe can coexist. The Fastlet container requests one CPU to leave scheduling room for the control plane and the one-CPU template builder on a four-core runner. Each sandbox keeps its one-vCPU, 512 MiB profile. The controller still calculates aggregate limits. The jobs share CPU within each runner, so timings include contention.

- Hot checks require a current pool cache receipt, two E9 restores with independent authentication and the node manifest. The node manifest must match the native template digest before the first SDK create.
- Cold checks build the template without a restore or a warm-image setting. The job verifies that the pool is at generation one and no sandbox or cached template directory exists before the SDK creates its first sandbox. Subsequent operations are unclassified.

E9 checks that the template ID equals the index key. The lab hashes that ID to locate the cache on the node. It compares the manifest against the digest of the template built in that job. The runtime checks individual artifact files. A second observation after the verifier requires the same manifest for hot jobs and for successful cold first loops. This later observation cannot establish which request populated the cache.

## Reading a run

If pool setup fails, check `pool_observation` in `lab.json`. It counts the pool's Fastlet Pods, ready Pods and unschedulable Pods, including those reporting insufficient CPU. Counts describe the last observation before teardown. A missing observation means the check was unavailable. Raw scheduler messages stay on the runner.

If the node check fails after recording the runtime images, look for `node_failure_step`. The value `pool-uid` covers reading and validating the SandboxPool UID in `opensandbox-dataplane`. The value `server-config` covers reading and checking the mounted configuration in `opensandbox-system`. The UID and configuration stay on the runner.

The host probe creates and closes one empty VM as the runner account. Compare `kvm_access_before_acl`, `kvm_access_after_vm` and `sdk_kvm_access_before_acl` in `lab.json` to see when access changed. The two `kvm_settled` flags record whether the device event queue drained within the observation window. They cannot establish why permissions changed. If access is missing, the lab requests read and write access for the runner account with `setfacl --no-mask`, checks that the permission bits have not changed and verifies effective access.

Immediately before the SDK verifier, `kvm_recheck` checks the original character device number, opens the device as the runner account and queries its API version. This check leaves VM creation to the runtime. It records `sdk_kvm_open` on success. A failed check sets `kvm_failure_step` and leaves the SDK stage at `NOT_RUN`.

For failures during preflight, verifier setup or the first SDK loop, `verifier_diagnostics` includes only fixed categories, known exception types and stage names. Unknown values map to `other`. If the bounded results file cannot be read, diagnostics are `unavailable`. A rejected summary can still have diagnostic labels. Only a validated summary provides case verdicts.

The job publishes only `lab.json` and, when available, the validated E10b `gate/summary.json` for seven days. Inspect the first failing stage, requested and observed cache state, first SDK step, per-case results, verifier exit code and cleanup separately. An unavailable stage has no downstream result. A step interrupted after starting remains marked as failed. Raw logs, request data, credentials and private reports stay on the temporary machine. The teardown step runs independently and checks container removal, XFS unmount and restoration of the inotify limit. It does not verify every host process, device ACL or network after teardown. A forced cancellation can prevent cleanup evidence from being collected.

The workflow propagates the verifier exit code. A failed check exits 1. An incomplete matrix with no failure exits 2. A successful individual loop does not establish a complete Gate 1a pass. Deployed TLS, external fault receipts, trusted-source review and cross-host recovery require separate evidence. Keep each attempt's version combination and outcomes separate.

Run the offline tests with `python3 -IB .github/scripts/osep0027/test_hosted.py`. They require only the standard library and do not start the lab.
