"""Run one fixed arithmetic command through the official Deep Agents E2B backend."""

import argparse
import json
import logging
import os
import re
import sys
import uuid
from importlib.metadata import version

VERSIONS = {"langchain-e2b": "0.0.7", "deepagents": "0.7.44", "e2b": "2.62.1"}
COMMAND = "printf 'osep0027-framework: %s\\n' \"$((2 + 3))\""
EXPECTED = "osep0027-framework: 5\n"
SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


def emit(run_id, event, **fields):
    print(json.dumps({"run_id": run_id, "event": event, **fields}), flush=True)


def load_backend():
    # E2B reads connection retries at import time. Require the launch environment.
    if os.environ.get("E2B_CONNECTION_RETRIES") != "0":
        raise ValueError("connection retry configuration")
    for package, expected in VERSIONS.items():
        if version(package) != expected:
            raise ValueError("installed version mismatch")
    from deepagents.backends.sandbox import BaseSandbox
    from e2b import Sandbox
    from langchain_e2b import E2BSandbox

    if not issubclass(E2BSandbox, BaseSandbox):
        raise ValueError("backend interface mismatch")
    return Sandbox, E2BSandbox


def run(args, sandbox_class, backend_class):
    emit(args.run_id, "create_started", allocation_unknown_if_no_receipt=True)
    try:
        sandbox = sandbox_class.create(
            template=os.environ["E2B_TEMPLATE"],
            timeout=120,
            api_url=os.environ["E2B_API_URL"],
            sandbox_url=os.environ["E2B_SANDBOX_URL"],
            retries=0,
            http_version="1.1",
            request_timeout=30,
            debug=False,
        )
    except Exception as exc:
        emit(args.run_id, "create_result", status="unknown", error_type=type(exc).__name__)
        return 1

    success = False
    receipt_id = None
    try:
        sandbox_id = sandbox.sandbox_id
        if not isinstance(sandbox_id, str) or not SAFE_ID.fullmatch(sandbox_id):
            emit(args.run_id, "create_result", status="unusable_id")
        else:
            receipt_id = sandbox_id
            emit(args.run_id, "create_result", status="accepted", sandbox_id=sandbox_id)
            backend = backend_class(sandbox=sandbox, workdir=args.workdir, timeout=30)
            result = backend.execute(COMMAND)
            success = result.exit_code == 0 and result.output == EXPECTED and not result.truncated
            # A backend error may embed an SDK exception in output. Never print it.
            emit(
                args.run_id,
                "command_result",
                status="verified" if success else "mismatch",
                sandbox_id=sandbox_id,
                expected_output=EXPECTED if success else None,
            )
    except Exception as exc:
        emit(args.run_id, "command_result", status="error", error_type=type(exc).__name__)
    finally:
        try:
            accepted = sandbox.kill(retries=0, http_version="1.1", request_timeout=30)
            emit(
                args.run_id,
                "kill_result",
                status="accepted" if accepted else "not_found",
                sandbox_id=receipt_id,
                native_cleanup_verified=False,
            )
            success = success and accepted
        except Exception as exc:
            emit(args.run_id, "kill_result", status="unknown", sandbox_id=receipt_id, error_type=type(exc).__name__)
            success = False
    return 0 if success else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-only", action="store_true", help="Check installation without network calls")
    parser.add_argument("--workdir", default="/home/ubuntu", help="Existing ordinary-user sandbox directory")
    parser.add_argument("--run-id", default=uuid.uuid4().hex, help="Non-secret operator-local receipt identity")
    args = parser.parse_args()
    if not SAFE_ID.fullmatch(args.run_id):
        print('{"event":"configuration_error","reason":"invalid_run_id"}', flush=True)
        return 2
    if not args.workdir.startswith("/") or any(ord(c) < 32 for c in args.workdir):
        emit(args.run_id, "configuration_error", reason="invalid_workdir")
        return 2
    # Disable dependency logging so HTTP diagnostics cannot leak endpoint/key data.
    logging.disable(logging.CRITICAL)
    try:
        sandbox_class, backend_class = load_backend()
    except Exception as exc:
        emit(args.run_id, "installation_error", error_type=type(exc).__name__)
        return 2
    emit(
        args.run_id,
        "installation_checked",
        versions=VERSIONS,
        connection_retries=0,
        sdk_retries=0,
        http_version="1.1",
    )
    if args.check_only:
        return 0
    if any(not os.environ.get(key) for key in ("E2B_API_KEY", "E2B_API_URL", "E2B_SANDBOX_URL", "E2B_TEMPLATE")):
        emit(args.run_id, "configuration_error", reason="missing_e2b_configuration")
        return 2
    try:
        return run(args, sandbox_class, backend_class)
    except KeyboardInterrupt:
        emit(args.run_id, "interrupted", inspect_existing_receipts=True)
        return 130
    except Exception as exc:
        emit(args.run_id, "runtime_error", error_type=type(exc).__name__)
        return 1


if __name__ == "__main__":
    sys.exit(main())
