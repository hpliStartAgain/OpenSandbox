# Manual E2B Gate 1a workflow

This experimental workflow runs one cold or hot sample on an existing Linux/amd64 KVM lab. It requires the [Gate 1a verifier](e2b-compat.md) and a separately reviewed shim with both API and router support. It does not provision a cluster, warm the cache or configure runner access.

> **Use an isolated runner.**
> Give this job a dedicated ephemeral runner with labels `self-hosted`, `Linux`, `X64` and `osep0027-kvm`. Restrict access to reviewed code. Configure deployment branches and reviewers for the `e2b-gate1a-trusted` environment before use. The workflow cannot enforce these administrative controls. Never run public pull requests on the same runner.

## Prepare the lab

Review the operating system, interpreter, bundled pip, standard library, runner service and Kubernetes and Docker tools. Install CPython 3.12.16 with `venv` and `ensurepip`. Start the runner outside any virtual environment with no inherited SDK credentials or Python, pip, uv or dynamic loader overrides.

Check the runner service environment before registering it. Remove `BASH_ENV`, `ENV`, inherited tracing through `SHELLOPTS` and any other shell startup overrides. A startup file can execute before the job script even with `--noprofile --norc`. The verification step refuses active Bash tracing before checking for a credential.

Place exactly the 27 Linux x86_64 wheels from `.github/scripts/e2b-gate1a-wheels.json` in an immutable directory. Verify the files against the reviewed source. The installer checks a private copy of each wheel and requires the matching hash in `e2b-gate1a-requirements.lock`. It uses no package index or source distributions.

Prepare a separate run spec for each cache state. Follow the verifier's input contract, omitting `wheelhouse_manifest` and `install_receipt`. The preparation step adds these paths to a private copy of the approved spec. Keep all source inputs read-only during the run. Store no credentials in either spec.

Set these environment variables through the protected GitHub environment's variables settings. Paths are absolute paths on the runner.

| Variable | Value |
|---|---|
| `E2B_GATE1A_PYTHON3_12_16` | Path to the trusted CPython binary |
| `E2B_GATE1A_PYTHON_SHA256` | Independently verified SHA-256 of the resolved executable |
| `E2B_GATE1A_WHEELHOUSE` | Directory containing only the pinned wheels |
| `E2B_GATE1A_COLD_SPEC`, `E2B_GATE1A_HOT_SPEC` | Approved cold and hot run specs |
| `E2B_GATE1A_COLD_SPEC_SHA256`, `E2B_GATE1A_HOT_SPEC_SHA256` | SHA-256 of the respective original spec bytes |

Set the environment secret `E2B_GATE1A_NATIVE_API_KEY` for the verification step. Leave the bootstrap and summary steps without native credentials.

## Run and review one sample

When the manual workflow is available, select a reviewed revision and one cache state. The preparation step checks the interpreter, selected spec, shim binary and required receipts, creates a fresh virtual environment, installs the SDK offline and checks the installation. The verification step starts the runner with isolated Python imports and the expected cache state. A nonzero verifier exit fails the job, including incomplete runs.

Only `summary.json` is eligible for artifact upload. It contains 95 statuses, bounded durations, counts, T1–T5 coverage, selected digests and the requested cache state. A successful preflight must record `first_create_cache_state.operator_supplied` even if SDK import fails. This label and the `cache_state` of any attempted first SDK loop must agree with the dispatch selection. This label describes the operator's claim for the first SDK loop. Check its status and the private cache receipt before interpreting a sample.

The exporter requires all 32 leaves without a built-in observation to remain `NOT_RUN`. A verdict after SDK import requires successful preflight and static input checks, matched dependency receipts, the checked-in manifest digest and a matching hash of this run's pip installation report. The exporter rejects inconsistent totals. It omits resource identities, raw errors, paths, URLs, headers, logs and free text.

A `runner_failure` recorded in a valid `results.json` forces `FAIL` even with zero failed cases. Only its phase is exported. If verification fails before the first evidence write or projection rejects the report, there is no summary artifact. Check the private runner and job logs. A cancelled job can leave a partial report. The summary alone cannot establish Gate 1a acceptance.

## Preserve evidence and reclaim the lab

1. Before dispatch, arrange a protected collection step outside the workflow that can run before the runner or its temporary storage is recycled, including on cancellation and timeout. Keep the runner isolated until collection and cleanup finish.
2. Match the GitHub run ID and attempt to the suffix `<run_id>-<attempt>` under `RUNNER_TEMP`. Copy `e2b-gate1a-private-<run_id>-<attempt>/evidence/` and `runner.log`, plus `run.json` and `install.json` from `e2b-gate1a-venv-<run_id>-<attempt>/`, to access-controlled storage. Preserve the approved inputs, original receipts, revision and available job logs there. Record any missing files. Never upload this collection as an Actions artifact.
3. Compare the private results and installation report digests with the summary if present. Review the original and derived specs, cache evidence, runtime observations and cleanup results. Record the first failed step and any gaps before discarding local copies.
4. After every run, especially after a forced stop, check the recorded listener ports and process identities on the isolated host. Confirm ownership before stopping any surviving shim. Use the verifier's `run` value from `results.json` to match native `osep0027-run` and `e2b-shim-adapter` metadata. Check instance IDs, CR UIDs and runtime resources in the selected lab. Escalate uncertain ownership to the lab operator. Keep manual cleanup separate from product reclamation results.
5. Verify the retained copy and record the final resource state. Remove only this attempt's private, virtual environment and summary directories, then recycle the ephemeral runner under the lab retention policy.

## Test locally

The unit tests use temporary files and require no runner registration, credentials or KVM access.

```bash
python3 -IB -m unittest discover -s .github/scripts/tests -p 'test_e2b_gate1a_ci.py' -v
actionlint -config-file .github/scripts/e2b-gate1a-actionlint.yaml .github/workflows/e2b-shim-gate1a.yml
```
