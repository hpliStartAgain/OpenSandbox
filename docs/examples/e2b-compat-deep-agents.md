---
title: Deep Agents E2B Compatibility Candidate
description: A pinned fork experiment that runs one arithmetic command through the official Deep Agents E2B backend.
---

# Deep Agents E2B Compatibility Candidate

This fork-only recipe is a proposed OSEP-0027 I3/D7 scenario. Maintainers have not selected or confirmed it. Local package and fixture checks do not establish compatibility with a deployed adapter; real environment acceptance remains required.

The recipe follows the [official integration's documented SDK usage](https://github.com/e2b-dev/langchain-e2b/blob/7039d3d1b2f084bcf3ca7bb8b636822a2d4d94f3/README.md): create an `e2b.Sandbox`, pass it to `E2BSandbox`, call `execute()`, and kill the sandbox. It uses `langchain-e2b==0.0.7`, `deepagents==0.7.44`, and `e2b==2.62.1`, targeting the experiment's envd `0.8.0` template. It does not construct an agent graph, call a model, use code interpreter, or install another sandbox service.

The only workload is `printf 'osep0027-framework: %s\n' "$((2 + 3))"`. `E2BSandbox.execute()` calls the SDK's ordinary `commands.run()` with an explicit working directory and a 30-second command timeout. The expected stdout is `osep0027-framework: 5` followed by a newline, with exit code zero. This does not validate other framework tools, file operations, pause/resume, or autonomous workloads.

## Prerequisites

- A disposable, authorized test environment with an approved envd `0.8.0` template, ordinary default user, `/bin/bash`, and an existing user working directory. The current experiment uses `/home/ubuntu`; `--workdir` passes this through the framework's public constructor without changing the user.
- Explicit compatibility control-plane and fixed data-plane URLs, with the environment's trusted TLS configuration. The SDK marks `api_url` / `E2B_API_URL` and `sandbox_url` / `E2B_SANDBOX_URL` deprecated. This pinned recipe depends on them; an SDK upgrade requires separate validation.
- CPython 3.12 on Linux/amd64 with glibc 2.28 or newer and a matching complete wheelhouse, or the same exact package set installed for another locally validated platform. A wheelhouse must include every required transitive dependency, even model client libraries declared by Deep Agents; no model key is needed or used.
- A controlled credential runner that injects `E2B_API_KEY` into the process. Keep keys out of shell arguments, source files, receipts, and logs.

## Install offline

From the repository root, create a disposable environment and install only the hash-locked wheels supplied for the target platform:

```bash
python3.12 -m venv .venv-e18
.venv-e18/bin/python -m pip install --no-index --find-links /path/to/verified/wheelhouse --only-binary=:all: --require-hashes -r examples/e2b-compat-deep-agents/requirements.txt
.venv-e18/bin/python -m pip check
E2B_CONNECTION_RETRIES=0 .venv-e18/bin/python examples/e2b-compat-deep-agents/main.py --check-only
```

The requirements file pins one wheel hash per package for CPython 3.12 Linux/amd64. It is not a cross-platform lock. The supplied wheelhouse and its per-file manifest are operator artifacts, not repository content. Verify their transfer hashes before installation. The `--check-only` invocation imports the real SDK and framework and checks versions without creating a sandbox.

## Configure and run

Set the following non-secret configuration to match the approved test environment:

| Variable or argument | Required behavior |
|---|---|
| `E2B_CONNECTION_RETRIES` | Set to `0` in the launch environment before Python starts; the SDK reads it at import time. The recipe refuses to import the SDK otherwise. |
| `E2B_API_URL` | Full compatibility control-plane URL; no cloud default is used. |
| `E2B_SANDBOX_URL` | Full fixed data-plane URL; no arbitrary-port route is required. |
| `E2B_TEMPLATE` | Approved template alias or ID in this adapter's mapping. |
| `E2B_API_KEY` | Injected by the operator's controlled credential runner. |
| `--workdir` | Existing ordinary-user directory, default `/home/ubuntu`. |
| `--run-id` | Optional non-secret local correlation label; defaults to a random UUID hex string. Never use a key, token, address, or user data. |

Launch the following process through that credential runner, preserving `E2B_CONNECTION_RETRIES=0` from program startup:

```bash
E2B_CONNECTION_RETRIES=0 .venv-e18/bin/python examples/e2b-compat-deep-agents/main.py --workdir /home/ubuntu --run-id e18-operator-run-01
```

The recipe explicitly sets SDK `retries=0`, `http_version="1.1"`, `debug=False`, a 30-second control-plane request timeout, and a 120-second sandbox lifetime on create. The backend command timeout is independently 30 seconds. The kill call also specifies zero retries and HTTP/1.1. It does not set lifecycle pause options, renew the sandbox, or replay commands. SDK error classification may perform a separate health probe; zero retries does not mean that every failure involves only one HTTP request.

## Interpret receipts and verify cleanup

Stdout contains JSON Lines with a common `run_id`. This identity stays in the operator's receipt stream; it is not sent as sandbox metadata. Keep the full stream for correlation with external native inspection.

- `installation_checked` records the exact package versions and fixed retry/HTTP settings.
- `create_started` precedes the request. `create_result` with `status="accepted"` includes `sandbox_id` immediately after a successful response. An absent or `unknown` result leaves allocation uncertain; do not rerun automatically. Use authorized native inspection to discover and clean any allocation.
- `command_result` with `status="verified"` proves only that the backend returned the exact expected text, zero exit code, and no truncation. Error text and mismatching output are suppressed because a framework error can include SDK diagnostics.
- `kill_result` reports `accepted`, `not_found`, or `unknown`. Associate it with the preceding `create_result` using `run_id`. `accepted` means the official SDK returned `True`; it does not prove native resources have disappeared. `not_found` means the SDK returned `False`; `unknown` means no conclusive deletion receipt was obtained.

The process exits zero only when the command matches and kill returns `True`. Configuration/import failures exit two; runtime failures exit one. No raw exception messages or tracebacks are printed by the recipe. After any known allocation, the recipe attempts kill even if command verification fails. An uncatchable termination or a lost create response still requires external native cleanup.

For real acceptance, separately record the deployed adapter/runtime/template and envd artifact identities, the exact frozen recipe, the successful command receipt, and native lookup/resource reclamation for the returned `sandbox_id`. A listening port, successful import, fixture response, or delete acknowledgment does not close T6/E18.
