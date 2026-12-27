# Hosted KVM check for OSEP-0027

The [fork workflow](../../workflows/e2b-hosted-kvm.yml) runs only on pushes to `hpliStartAgain/OpenSandbox` branch `ci/osep0027-e10d-hosted-kvm`. GitHub Actions must be enabled on the fork. To repeat a sample, use **Re-run jobs** on that run. A retry creates a new machine. This workflow has no pull request trigger, default-branch requirement or stored lab secrets. The manual self-hosted workflow remains separate.

Each job uses a new standard Ubuntu 24.04 x64 runner. Nested virtualization is [experimental on GitHub-hosted runners](https://docs.github.com/en/actions/concepts/runners/github-hosted-runners). The runner account must be able to create a KVM VM. If needed, the job grants just that account access to the device on the disposable runner. It also requires TUN, XFS reflink, cgroup v2, Docker, sudo, at least 20 GiB free and public access to source and image registries. Insufficient resources stop the job. Never run the provisioning scripts on a workstation or shared host.

## What runs

[hosted.py](hosted.py) pins the source revisions. The lab follows the [community single-node experiment](https://github.com/lilong555/fast-sandbox/actions/runs/51899861695) with the 91c7b25c integration harness, 96e41031 Fast Sandbox runtime, 48b0ead2 native server and a digest-pinned envd-only image. The job exports a disposable copy, builds the native components without OverlayBD, supplies the verified image as a builder tar and leaves the template MITM CA unset for this prototype. The pool's separate egress CA check remains enabled. The ordinary CLI template, node-agent and echo endpoint are outside this check.

Both jobs use a fresh single-node Kind cluster, local RustFS, the signed ingress gateway and the reviewed single-process Go [test entry point](https://github.com/hpliStartAgain/OpenSandbox/tree/7ab2ee694ce272b2d8761e66e156f5d691d5bcdd/components/e2b-shim/tests/gate1a). The control and data listeners use loopback HTTP. The installer downloads only the 27 hash-locked wheels and installs them offline in a new CPython 3.12.16 virtual environment. The SDK is unmodified e2b 2.62.1. The checks retain the native 30-second readiness budget and disable both SDK retry layers.

- Hot checks require a current pool cache receipt, two E9 restores with independent authentication and the node manifest. The first SDK create is measured separately.
- Cold checks build the template without a restore or a warm-image setting. The job verifies that no sandbox and no cached template directory exist before the SDK creates its first sandbox. Subsequent operations are unclassified.

## Reading a run

The job publishes only `lab.json` and, when available, the validated E10b `gate/summary.json` for seven days. Inspect the first failing stage, requested and observed cache state, first SDK step, per-case results, verifier exit code and cleanup separately. An unavailable stage has no downstream result. A step interrupted after starting remains marked as failed. Raw logs, request data, credentials and private reports stay on the temporary machine. The teardown step runs independently and checks container and mount removal. A forced cancellation can prevent cleanup evidence from being collected.

The workflow propagates the verifier exit code. A failed check exits 1. An incomplete matrix with no failure exits 2. A successful individual loop does not establish a complete Gate 1a pass. Deployed TLS, external fault receipts, trusted-source review and cross-host recovery require separate evidence. Keep each attempt's version combination and outcomes separate.

Run the offline tests with `python3 -IB .github/scripts/osep0027/test_hosted.py`. They require only the standard library and do not start the lab.
