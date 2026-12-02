# Copyright 2026 The OpenSandbox Authors
# SPDX-License-Identifier: Apache-2.0
"""Run with uv run --project server python kubernetes/test/credential_bound_kind.py.

Requires Go, Docker, Kind and kubectl. Set EGRESS_IMAGE to a local compatible
image, or build it with docker build -f components/egress/Dockerfile -t egress:guard .
"""

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

from kubernetes import watch
from kubernetes.client import ApiException

from opensandbox_server.api.schema import ImageSpec, NetworkPolicy
from opensandbox_server.config import EgressConfig, KubernetesRuntimeConfig
from opensandbox_server.services.helpers import credential_proxy_mode_env
from opensandbox_server.services.k8s.batchsandbox_provider import BatchSandboxProvider
from opensandbox_server.services.k8s.client import K8sClient
from opensandbox_server.services.k8s.workload_provider import EgressWorkloadSettings

ROOT = Path(__file__).resolve().parents[2]
PRE_GUARD = "b6a7feaca13685331fddb0128a3be6f71bd07b07"
EGRESS = os.environ.get("EGRESS_IMAGE", "egress:guard")
EXECD = os.environ.get("EXECD_IMAGE", "opensandbox/execd:v1.1.0")
APP = "debian:bookworm-slim"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def wait_for(check, description, timeout=120):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.4)
    raise RuntimeError(f"Timed out waiting for {description}")


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def create(provider, resource, mode):
    config = EgressConfig(image=EGRESS, mode="dns+nft", credential_proxy_interception_mode=mode)
    provider.create_workload(
        sandbox_id=resource, namespace="default", image_spec=ImageSpec(uri=APP),
        entrypoint=["/bin/sh", "-c", "touch /tmp/workload-started && sleep 600"],
        env={}, resource_limits={}, labels={}, expires_at=None, execd_image=EXECD,
        egress_settings=EgressWorkloadSettings(
            image=EGRESS, mode=config.mode, credential_proxy_enabled=True, require_credential_bound=mode == "credential-bound",
            auth_token=secrets.token_hex(32), env=credential_proxy_mode_env(config, True, {}),
            network_policy=NetworkPolicy(default_action="allow"), disable_ipv6=False,
            resource_requests=None, resource_limits=None,
        ),
    )


def verify(tmp, stack):
    from opensandbox_server.services.k8s.egress_helper import CREDENTIAL_BOUND_OWNER, CREDENTIAL_BOUND_POD

    name = "credential-pod-" + uuid4().hex[:10]
    kubeconfig = str(tmp / "kubeconfig")
    binary = str(tmp / "controller")
    run("go", "build", "-o", binary, "./cmd/controller", cwd=ROOT / "kubernetes")
    # Compile the preceding draft revision so mixed-version behavior exercises
    # both versions of the scheduling logic.
    legacy_src = tmp / "pre-guard"
    legacy_src.mkdir()
    archive = str(tmp / "pre-guard.tar")
    run("git", "archive", "-o", archive, PRE_GUARD, "kubernetes", "server/opensandbox_server", cwd=ROOT)
    run("tar", "-xf", archive, "-C", str(legacy_src))
    legacy_binary = str(tmp / "previous-controller")
    run("go", "build", "-o", legacy_binary, "./cmd/controller", cwd=legacy_src / "kubernetes")
    for image in [EXECD, APP]:
        if subprocess.run(["docker", "image", "inspect", image], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode:
            run("docker", "pull", image)
    run("docker", "image", "inspect", EGRESS, stdout=subprocess.DEVNULL)
    kind_args = ["--image", os.environ["KIND_NODE_IMAGE"]] if "KIND_NODE_IMAGE" in os.environ else []
    stack.callback(run, "kind", "delete", "cluster", "--name", name, "--kubeconfig", kubeconfig)
    run("kind", "create", "cluster", "--name", name, "--kubeconfig", kubeconfig, "--wait", "120s", *kind_args)
    archive = str(tmp / "images.tar")
    arch = run("docker", "version", "--format", "{{.Server.Arch}}", capture_output=True).stdout.strip()
    run("docker", "image", "save", "--platform", "linux/" + arch, "-o", archive, EGRESS, EXECD, APP)
    run("kind", "load", "image-archive", "--name", name, archive)

    def kubectl(*args, obj=None):
        return run("kubectl", "--kubeconfig", kubeconfig, *args,
                   input=json.dumps(obj) if obj is not None else None, stdout=subprocess.PIPE).stdout

    def get(kind, resource):
        raw = kubectl("get", kind, resource, "--ignore-not-found", "-o", "json")
        return json.loads(raw) if raw else {}

    def start_controller(executable=binary):
        proc = subprocess.Popen([executable, "--health-probe-bind-address=0", "--metrics-bind-address=0"],
                                env={**os.environ, "KUBECONFIG": kubeconfig, "POD_NAMESPACE": "default"},
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(stop, proc)
        return proc

    kubectl("create", "-f", str(ROOT / "kubernetes/config/crd/bases"))
    kubectl("wait", "--for=condition=Established", "crd", "--all", "--timeout=60s")
    # Run independently without leader election to exercise cross-process CAS.
    controllers = [start_controller(), start_controller()]
    client = K8sClient(KubernetesRuntimeConfig(kubeconfig_path=kubeconfig, informer_watch_timeout_seconds=1))
    stack.callback(client.stop_informers)
    provider = BatchSandboxProvider(client)
    sandbox = "guarded"
    pod = sandbox + "-0"
    pod_api = client.get_core_v1_api()
    observation_rv = pod_api.list_namespaced_pod("default").metadata.resource_version


    create(provider, sandbox, "credential-bound")

    def phase(resource="guarded"):
        return get("batchsandbox", resource).get("status", {}).get("phase")

    wait_for(lambda: phase() == "Succeed", "authorized Pod readiness")
    assert all(proc.poll() is None for proc in controllers)
    source = get("pod", pod)
    bs = get("batchsandbox", sandbox)
    uid = source["metadata"]["uid"]
    annotations = bs["metadata"]["annotations"]
    assert annotations[CREDENTIAL_BOUND_OWNER] == bs["metadata"]["uid"]
    assert annotations[CREDENTIAL_BOUND_POD] == source["metadata"]["annotations"][CREDENTIAL_BOUND_POD] == uid
    assert not source["spec"].get("schedulingGates")
    assert bs["spec"]["template"]["spec"]["schedulingGates"]
    kubectl("exec", pod, "-c", "sandbox", "--", "test", "-f", "/tmp/workload-started")
    try:
        provider.pause_sandbox(sandbox, "default")
    except ValueError as err:
        assert "unsupported" in str(err)
    else:
        raise AssertionError("pause accepted")
    client.stop_informers()
    assert "pause" not in get("batchsandbox", sandbox)["spec"]
    assert json.loads(kubectl("get", "sandboxsnapshots", "-o", "json"))["items"] == []

    for proc in controllers:
        stop(proc)
    previous_controller = start_controller(legacy_binary)
    # Exercise an already-provisioned pre-guard sandbox as well. This process
    # imports both the provider and the SDK-side settings from the old revision.
    run(sys.executable, "-c", """
from credential_bound_kind import BatchSandboxProvider, K8sClient, KubernetesRuntimeConfig, create
import sys
client = K8sClient(KubernetesRuntimeConfig(kubeconfig_path=sys.argv[1]))
create(BatchSandboxProvider(client), "pre-upgrade", "credential-bound")
""", kubeconfig, cwd=legacy_src, env={**os.environ, "PYTHONPATH": os.pathsep.join([
        str(legacy_src / "server"), str(Path(__file__).resolve().parent),
    ])})
    wait_for(lambda: phase("pre-upgrade") == "Succeed", "previous controller and provider to start original Pod")
    create(provider, "mixed-create", "credential-bound")
    mixed = wait_for(lambda: get("pod", "mixed-create-0"), "old controller to copy a new gated template")
    assert mixed["spec"]["schedulingGates"] and not mixed["spec"].get("nodeName")
    pre_upgrade_uid = get("pod", "pre-upgrade-0")["metadata"]["uid"]
    assert not get("pod", "pre-upgrade-0")["spec"].get("schedulingGates")
    assert get("pod", pod)["metadata"]["uid"] == uid
    kubectl("exec", pod, "-c", "sandbox", "--", "test", "-f", "/tmp/workload-started")
    kubectl("delete", "pod", pod, "--wait=true", "--timeout=90s")

    def old_controller_replacement():
        current = get("pod", pod)
        if current.get("metadata", {}).get("uid") in (None, uid):
            return None
        conditions = current.get("status", {}).get("conditions", [])
        if any(c.get("reason") == "SchedulingGated" for c in conditions):
            assert not current["spec"].get("nodeName")
            assert not current["status"].get("containerStatuses")
            return current["metadata"]["uid"]
        return None

    legacy_successor = wait_for(old_controller_replacement, "previous controller's gated replacement")
    stop(previous_controller)
    start_controller()
    wait_for(lambda: phase() == "Failed", "restarted controller to reject legacy replacement")
    assert get("pod", pod)["metadata"]["uid"] == legacy_successor
    wait_for(lambda: phase("pre-upgrade") == "Failed", "new controller to reject unverifiable older backend")
    assert get("pod", "pre-upgrade-0")["metadata"]["uid"] == pre_upgrade_uid
    kubectl("exec", "pre-upgrade-0", "-c", "sandbox", "--", "test", "-f", "/tmp/workload-started")
    kubectl("delete", "pod", "pre-upgrade-0", "--timeout=90s")
    kubectl("delete", "pod", pod, "--timeout=90s")
    assert not get("pod", pod)
    # Restore an actual previously authorized Pod manifest under its old name.
    # Its saved annotation still names the old UID. The first init must exit
    # before execd, the signed startup probe, or the application can start.
    replay = {"apiVersion": "v1", "kind": "Pod", "metadata": {
        "name": pod, "annotations": {CREDENTIAL_BOUND_POD: uid},
        "ownerReferences": source["metadata"]["ownerReferences"],
    }, "spec": source["spec"]}
    kubectl("create", "-f", "-", obj=replay)

    def blocked():
        current = get("pod", pod)
        init = current.get("status", {}).get("initContainerStatuses", [])
        if init and init[0].get("restartCount", 0) > 0:
            assert init[0]["name"] == "egress" and not init[0]["started"]
            assert init[0]["lastState"]["terminated"]["exitCode"] != 0
            assert all(not c.get("containerID") for c in current["status"].get("containerStatuses", []))
            return current["metadata"]["uid"]
        return None

    replacement = wait_for(blocked, "restored Pod UID check")
    assert replacement != uid and get("batchsandbox", sandbox)["metadata"]["annotations"][CREDENTIAL_BOUND_POD] == uid
    kubectl("delete", "batchsandbox", sandbox, "--cascade=foreground", "--timeout=90s")
    wait_for(lambda: not get("pod", pod), "foreground Pod deletion")
    # Replay only the desired resource, even omitting the controller's spent
    # reservation. Restoring it cannot mint a grant for the new backend UID.
    restored = {"apiVersion": bs["apiVersion"], "kind": bs["kind"], "metadata": {
        "name": sandbox, "annotations": {CREDENTIAL_BOUND_OWNER: bs["metadata"]["uid"]},
    }, "spec": bs["spec"]}
    kubectl("create", "-f", "-", obj=restored)
    wait_for(lambda: phase() == "Failed", "restored backend rejection")
    assert get("batchsandbox", sandbox)["metadata"]["uid"] != bs["metadata"]["uid"] and not get("pod", pod)
    try:
        provider.rollback_credential_bound_create(sandbox, "default", bs["metadata"]["uid"])
    except ApiException as err:
        assert err.status == 409
    else:
        raise AssertionError("stale rollback deleted the restored backend")
    assert get("batchsandbox", sandbox)["metadata"]["uid"] != bs["metadata"]["uid"]
    started = set()
    for event in watch.Watch().stream(
        pod_api.list_namespaced_pod, "default", field_selector=f"metadata.name={pod}",
        resource_version=observation_rv, timeout_seconds=2,
    ):
        observed = event["object"]
        for container in observed.status.container_statuses or []:
            if container.name == "sandbox" and container.container_id:
                started.add(observed.metadata.uid)
    assert started == {uid}, f"unexpected workload Pod UIDs: {started}"
    legacy = []
    for mode in (None, "all"):
        resource = "legacy-" + (mode or "unset")
        create(provider, resource, mode)
        wait_for(lambda: phase(resource) == "Succeed", f"{resource} first Pod")
        previous = get("pod", resource + "-0")
        assert not previous["spec"].get("schedulingGates")
        kubectl("delete", "pod", resource + "-0", "--timeout=90s")

        def replaced():
            current = get("pod", resource + "-0")
            return (current.get("metadata", {}).get("uid") not in (None, previous["metadata"]["uid"])
                    and any(c["type"] == "Ready" and c["status"] == "True"
                            for c in current.get("status", {}).get("conditions", [])))

        wait_for(replaced, f"{resource} replacement")
        legacy.append(mode or "unset")
    assert phase("pre-upgrade") == "Failed" and not get("pod", "pre-upgrade-0")
    assert phase("mixed-create") == "Failed"
    mixed_end = get("pod", "mixed-create-0")
    assert mixed_end["metadata"]["uid"] == mixed["metadata"]["uid"] and not mixed_end["spec"].get("nodeName")
    assert not mixed_end["status"].get("containerStatuses")
    print(json.dumps({"kubernetes": json.loads(kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"],
                      "egressImageID": run("docker", "image", "inspect", "-f", "{{.Id}}", EGRESS, capture_output=True).stdout.strip(),
                      "previousController": PRE_GUARD, "previousControllerGatedPodUID": legacy_successor,
                      "preUpgradeBackend": "Failed; original Pod retained until deletion", "legacyReplacement": legacy, "firstPodUID": uid, "replayedPodUID": replacement, "workloadPodUIDCount": len(started),
                      "controllerRestart": "Failed", "restoredBackend": "Failed", "pause": "rejected"}, indent=2))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory, ExitStack() as cleanup:
        verify(Path(directory), cleanup)
