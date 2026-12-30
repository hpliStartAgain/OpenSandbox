#!/usr/bin/env python3
# Copyright 2026 The OpenSandbox Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Run the fork's reviewed checks on a disposable GitHub-hosted x64 runner."""
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import tomllib

HERE = Path(__file__).resolve().parent
REVISIONS = {
    "STACK": "91c7b25c344f1cf4f8f346437a393eb81854746c",
    "SERVER": "48b0ead2a0d2648ba22c877383e95a00c0b3648a",
    "FSB": "96e41031cb091d099ab6f15d4da5528835d065b0",
    "TEMPLATE": "33202e5c5cd44eeea51b658325beae36cc0c4fed",
    "SHIM": "7ab2ee694ce272b2d8761e66e156f5d691d5bcdd",
    "RUNNER_REV": "c8ecc61e6e54e38108c7f006cee0bc72ad9eeccc",
    "EVIDENCE": "648806d085347d8be810bb969ab90a974b67d8fd",
    "INSTALLER": "4cdd4fdd3da612acb27de9d674116723753abd2b",
}
HARNESS = "94c91f589ea6d12779f91b76cfecb1e09ea9280ce17c775f8447c29289b16fcf"
POOL_SOURCE = "95998787a1d9bcd0b75042c1c61cd3d8593cc8b50740626b78fabf583c0ecdcd"
IMAGE = ("crpi-m4ebzf3qn4yixelo.cn-hangzhou.personal.cr.aliyuncs.com/jianpingpei/envd-only"
         "@sha256:8b462814d1f3a867404540f765ab29b10b7e79d335319cf25d827ca525e6ac06")
ENVD = "101e86ad3841eb289c4332c58f8d756b6f3bd0e166a98554cb687b7290bf7347"
POOL = "firecracker-egress-pool"
NS = "opensandbox-dataplane"
CLUSTER = "osep0027"
NODE = CLUSTER + "-control-plane"
CONTEXT = "kind-" + CLUSTER
SERVER = "http://127.0.0.1:18080"
STATE = "/var/lib/fast-sandbox"
STORE = "osep0027-rustfs"
STEPS = ("host", "sources", "image", "stack", "node", "template", "prewarm",
         "restores", "install", "cache", "kvm_recheck", "sdk", "summary", "post_cache", "cleanup")


def require(ok):
    if not ok:
        raise ValueError("hosted lab check failed")


def sha(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, sort_keys=True, allow_nan=False) + "\n")
    tmp.replace(path)
    return path


def verify_guest_tar(path, expected):
    # Read the Docker save index in place. Never unpack guest paths on the runner.
    with tarfile.open(path, "r:") as archive:
        def read(name):
            member = archive.getmember(name)
            require(member.isfile() and 0 < member.size <= 1 << 20)
            return archive.extractfile(member).read()

        entry, = json.loads(read("manifest.json"))
        require("osep0027-guest:verified" in entry["RepoTags"])
        digest = "sha256:" + hashlib.sha256(read(entry["Config"])).hexdigest()
        require(digest == expected)
        return digest


def lab_script(original):
    """Select native-only stages in a private copy of the pinned harness."""
    require(hashlib.sha256(original.encode()).hexdigest() == HARNESS)
    text = original.replace('SERVER_API_KEY="fast-sandbox-env"', 'SERVER_API_KEY="$LAB_API_KEY"')
    # The prototype must leave the golden image free of an injected CA.
    # Keep the distinct pool egress CA, identity and readiness checks.
    text = re.sub(r'^template_mitm_ca_secret(?:_key)? = .*\n', '', text, flags=re.M)
    text = re.sub(r'^\s*run_stage "[^"\n]*" (ensure_osb|node_agent_up|mitm_echo_up)\n', '\n', text, flags=re.M)
    start = text.index('\tFSB_SRC_DIR="$FSB_DIR"')
    stop = text.index('\tlog "building the OpenSandbox egress', start)
    text = text[:start] + '\tbash "$LAB_SCRIPTS/build-native.sh"\n' + text[stop:]
    start = text.index('\tlog "building the OpenSandbox node-agent')
    text = text[:start] + text[text.index('\tpass "images built', start):]
    start = text.index('\ntemplate_up() {')
    stop = text.index('\n}', start)
    text = (text[:start] + '\ntemplate_up() {\n\tkind load docker-image "$IMG_BUILDER" --name "$KIND_CLUSTER"'
            + text[stop:])
    # A loop-backed findmnt source is /dev/loopN, not the image filename.
    # Only detach the loop mount whose backing file belongs to this run.
    start = text.index('\nstateroot_xfs_down() {')
    stop = text.index('\n}', start)
    return text[:start] + r"""
stateroot_xfs_down() {
    if mountpoint -q "$XFS_MOUNT_POINT"; then
        local device
        device="$(findmnt -n -o SOURCE --mountpoint "$XFS_MOUNT_POINT")"
        [[ "$(sudo_ losetup --noheadings --output BACK-FILE "$device")" == "$XFS_LOOP_FILE" ]] || return 1
        sudo_ umount "$XFS_MOUNT_POINT"
    fi
    rm -f "$XFS_LOOP_FILE"
""" + text[stop:]


def configure_pool(path):
    # LegacySlot otherwise reserves one CPU per slot plus Fastlet overhead.
    # The builder must also fit while the pool is running on this single node.
    require(sha(path) == POOL_SOURCE)
    source = path.read_text()
    anchor = '      - name: fastlet\n        image: "@FASTLET_IMAGE@"\n'
    require(source.count(anchor) == 1)
    path.write_text(source.replace(anchor, anchor + '        resources:\n          requests:\n            cpu: "1"\n'))


def warm(pool, template):
    if template not in pool["spec"].get("warmImages", []):
        return False
    rows = [row for row in pool["status"].get("warmImages", []) if row["image"] == template]
    if len(rows) != 1:
        return False
    row = rows[0]
    return (row.get("observedGeneration") == pool["metadata"]["generation"]
            and row.get("cachedFastlets") == row.get("desiredFastlets", 0) == 1
            and not row.get("pullingFastlets") and not row.get("failedFastlets"))


def first_details(row):
    # All output is allowlisted. Never copy failure messages, command
    # contents, instance IDs or headers into a public artifact.
    result = {}
    if row.get("step") in ("create", "command", "native", "directory", "write", "read", "kill", "release"):
        result["step"] = row["step"]
    for key in ("http", "exit_code", "bytes", "create_elapsed_s"):
        value = row.get(key)
        if type(value) in (float, int) and 0 <= value <= 1_000_000:
            result[key] = value
    for key in ("first_observation_after_trigger_s", "confirmed_release_after_trigger_s"):
        value = row.get(key)
        if type(value) in (int, float) and 0 <= value <= 1200 and math.isfinite(value):
            result[key] = value
    for key, allowed in (("sdk_request_timeout_s", (60, 190)), ("requested_lifetime_s", (300,))):
        if type(row.get(key)) is int and row[key] in allowed:
            result[key] = row[key]
    reason = row.get("remaining_lifetime_estimate_reason")
    reasons = ("create_not_returned", "post_command_native_observation_not_reached", "native_observation_unavailable",
               "native_date_unavailable", "native_clock_unreliable", "expiration_unusable", "estimated_from_later_native_read")
    if type(reason) is str and reason in reasons:
        result["remaining_lifetime_estimate_reason"] = reason
        lower_key, upper_key = "remaining_lifetime_at_create_return_lower_s", "remaining_lifetime_at_create_return_upper_s"
        lower, upper = row.get(lower_key), row.get(upper_key)
        if lower_key in row and upper_key in row and lower is None and upper is None:
            result.update({lower_key: None, upper_key: None})
        elif reason == "estimated_from_later_native_read" and type(lower) in (int, float) and type(upper) in (int, float) \
                and 0 <= lower <= upper <= 3600 and math.isfinite(lower) and math.isfinite(upper):
            result.update({lower_key: lower, upper_key: upper})
            delay = row.get("native_clock_sample_after_create_s")
            if type(delay) in (int, float) and 0 <= delay <= 900 and math.isfinite(delay):
                result["native_clock_sample_after_create_s"] = delay
    for key in ("kill_accepted", "native_absent", "cr_absent"):
        if type(row.get(key)) is bool:
            result[key] = row[key]
    if "stdout" in row:
        result["stdout_matches"] = row["stdout"] == "e10-first\nubuntu\n"
    if "directory_mode" in row:
        result["private_directory"] = row["directory_mode"] == "0700" and row.get("owner") == "ubuntu"
    return result


class Lab:
    def __init__(self, temp, mode):
        self.root = temp / "osep0027-private"
        self.public = temp / "osep0027-public"
        self.mode = mode
        self.work = self.root / "work"
        self.checks = self.root / "checks/scripts/fast-sandbox-env"
        self.start = self.root / "stack/scripts/fast-sandbox-env/integration-env.sh"
        self.install = self.root / "checks/.github/scripts/e2b-gate1a-prepare.py"
        self.env = {
            "HOME": os.environ["HOME"], "PATH": os.environ["PATH"], "LANG": "C.UTF-8",
            "KUBECONFIG": str(self.root / "kubeconfig"), "GIT_TERMINAL_PROMPT": "0",
        }
        self.config = self.root / "mounted.toml"
        self.output = self.public / "lab.json"
        self.report = {"cache_requested": mode, "pins": REVISIONS, "workflow_sha": os.environ["GITHUB_SHA"],
                       "sdk": "2.62.1", "steps": dict.fromkeys(STEPS, "NOT_RUN")}
        self.stage = None

    def begin(self, step):
        self.stage = step
        self.report["steps"][step] = "FAIL"  # Includes interruption before completion.
        write(self.output, self.report)
        print("Starting " + step, flush=True)

    def finish(self, status="PASS"):
        self.report["steps"][self.stage] = status
        write(self.output, self.report)
        print(self.stage + " " + status, flush=True)
        self.stage = None

    def execute(self, *args, extra=None, seconds=60, read=False, check=True):
        with (self.root / "private.log").open("ab") as log:
            proc = subprocess.run(args, cwd=self.root, env={**self.env, **(extra or {})}, check=check,
                                  timeout=seconds, stdin=subprocess.DEVNULL, stderr=log,
                                  stdout=subprocess.PIPE if read else log)
        if read:
            require(len(proc.stdout) <= 4 << 20)
            return proc.stdout
        return proc.returncode

    def kube(self, *args):
        return self.execute("kubectl", "--context", CONTEXT, "--request-timeout=15s", *args, read=True)

    def pool_request(self, verb, *args):
        return self.kube("-n", NS, verb, "sandboxpools.sandbox.fast.io", POOL, *args)

    def pool(self):
        obj = json.loads(self.pool_request("get", "-o", "json"))
        require(obj["metadata"]["uid"] == self.uid)
        return obj

    def observe_pool_failure(self):
        # Best effort before teardown. Only counts may leave the runner.
        try:
            selector = f"app=sandbox-fastlet,fast-sandbox.io/pool={POOL}"
            pods = json.loads(self.kube("-n", NS, "get", "pods", "-l", selector, "-o", "json"))["items"]
            counts = {"pods": len(pods), "ready": 0, "unschedulable": 0, "insufficient_cpu": 0}
            for pod in pods:
                conditions = {c["type"]: c for c in pod["status"].get("conditions", [])}
                if conditions.get("Ready", {}).get("status") == "True":
                    counts["ready"] += 1
                scheduled = conditions.get("PodScheduled", {})
                if scheduled.get("status") == "False" and scheduled.get("reason") == "Unschedulable":
                    counts["unschedulable"] += 1
                    if "Insufficient cpu" in scheduled.get("message", ""):
                        counts["insufficient_cpu"] += 1
            self.report["pool_observation"] = counts
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError):
            pass

    def host(self):
        self.begin("host")
        gib = 1024**3
        space = shutil.disk_usage(self.root).free // gib
        self.report.update(free_gib=space, cpus=os.cpu_count(), host_kernel=platform.release(),
                           kvm_present=Path("/dev/kvm").is_char_device(), tun_present=Path("/dev/net/tun").is_char_device())
        print("Host", json.dumps({key: self.report[key] for key in
                                  ("free_gib", "cpus", "kvm_present", "tun_present")}), flush=True)
        require(space >= 20 and Path("/dev/net/tun").is_char_device() and Path("/dev/kvm").is_char_device())
        require(not Path(STATE).exists())
        packages = [pkg for tool, pkg in (("mkfs.xfs", "xfsprogs"), ("setfacl", "acl")) if not shutil.which(tool)]
        if packages:
            self.execute("sudo", "-n", "apt-get", "-qq", "update", seconds=180)
            self.execute("sudo", "-n", "apt-get", "-qq", "install", "-y", *packages, seconds=180)
        self.probe_kvm()
        require(self.execute("docker", "info", "--format", "{{.CgroupVersion}}", read=True).strip() == b"2")
        require(not self.execute("docker", "ps", "-aq", read=True).strip())
        if "xfs" not in Path("/proc/filesystems").read_text().split():
            self.execute("sudo", "-n", "modprobe", "xfs")
        self.finish()

    def settle_devices(self):
        # A non-root settle is a diagnostic, not a barrier for future events.
        try:
            return self.execute("udevadm", "settle", "--timeout=10", seconds=15, check=False) == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def probe_kvm(self, *, before_sdk=False):
        prefix = "sdk_" if before_sdk else ""
        if before_sdk:
            self.report["sdk_kvm_settled"] = self.settle_devices()
        self.report["kvm_failure_step"] = "identity"
        device = os.lstat("/dev/kvm")
        require(stat.S_ISCHR(device.st_mode))
        if before_sdk:
            require(device.st_rdev == self.kvm_device)
        else:
            self.kvm_device = device.st_rdev
        mode = device.st_mode & 0o777
        self.report[prefix + "kvm_mode"] = format(mode, "03o")
        accessible = os.access("/dev/kvm", os.R_OK | os.W_OK)
        self.report[prefix + "kvm_access_before_acl"] = accessible
        if not accessible:
            self.report["kvm_failure_step"] = "grant"
            self.execute("sudo", "-n", "setfacl", "--no-mask", "-m", f"u:{os.getuid()}:rw", "/dev/kvm")
            self.report["kvm_failure_step"] = "identity"
            current = os.lstat("/dev/kvm")
            require(stat.S_ISCHR(current.st_mode) and current.st_rdev == self.kvm_device
                    and os.path.samestat(device, current))
            self.report["kvm_failure_step"] = "mode-changed"
            require(current.st_mode & 0o777 == mode)
            self.report["kvm_failure_step"] = "grant-ineffective"
            require(os.access("/dev/kvm", os.R_OK | os.W_OK))

        # Only the initial host probe creates a VM. Creating one immediately
        # before verification could trigger a new device change event.
        self.report["kvm_failure_step"] = "open"
        fd = os.open("/dev/kvm", os.O_RDWR | os.O_NOFOLLOW)
        try:
            self.report["kvm_failure_step"] = "identity"
            require(os.path.samestat(device, os.fstat(fd)))
            self.report["kvm_failure_step"] = "api-version"
            require(fcntl.ioctl(fd, 0xAE00, 0) == 12)
            if not before_sdk:
                self.report["kvm_failure_step"] = "create-vm"
                os.close(fcntl.ioctl(fd, 0xAE01, 0))
        finally:
            os.close(fd)
        if before_sdk:
            self.report["kvm_failure_step"] = "recheck"
            require(os.access("/dev/kvm", os.R_OK | os.W_OK))
            self.report["sdk_kvm_open"] = True
        else:
            self.report["kvm_create_vm"] = True
            print("KVM_CREATE_VM PASS", flush=True)
            self.report["kvm_settled"] = self.settle_devices()
            time.sleep(1)
            self.report["kvm_access_after_vm"] = os.access("/dev/kvm", os.R_OK | os.W_OK)
        del self.report["kvm_failure_step"]

    def stack_env(self):
        return {
            "WORK": str(self.work), "LAB_ROOT": str(self.root), "LAB_SCRIPTS": str(HERE),
            "LAB_API_KEY": (self.root / "api").read_text(), "FSB": REVISIONS["FSB"],
            "KIND_CLUSTER": CLUSTER, "KIND_SINGLE": "1", "KIND_RETAIN": "0",
            "FSB_DIR": str(self.work / "fast-sandbox"), "FSB_GOPROXY": "https://proxy.golang.org,direct",
            "RUSTFS_CONTAINER": STORE, "EGRESS_IMAGE": "opensandbox/egress:osep0027",
            # Restart, auth-a and auth-b can all still exist at the next create.
            "OCI_STACK": "0", "WARM_IMAGES": "0", "MAX_SANDBOXES_PER_POD": "4",
            "MITM_ECHO_CONTAINER": "osep0027-echo",
        }

    def provision(self):
        self.begin("sources")
        self.execute("bash", HERE / "sources.sh", extra={**REVISIONS, "LAB_ROOT": str(self.root)}, seconds=480)
        self.start.write_text(lab_script(self.start.read_text()))
        pool_path = self.start.parent / "manifests/pool" / (POOL + ".yaml")
        configure_pool(pool_path)
        self.report["pool_source_sha256"] = sha(pool_path)
        self.execute("bash", "-n", self.start)
        self.report["rendered_script_sha256"] = sha(self.start)
        self.finish()
        self.begin("image")
        # Reuse E9's stopped-container check before giving the image to the builder.
        checked = json.loads(self.execute(
            sys.executable, "-IB", "-c",
            "import json,runpy,sys; print(json.dumps(runpy.run_path(sys.argv[1])['check_image'](sys.argv[2])))",
            self.checks / "envd-only.py", IMAGE, seconds=400, read=True))
        require(checked["manifest"] == IMAGE.split("@")[1] and checked["envd_sha256"] == ENVD)
        self.execute("docker", "tag", IMAGE, "osep0027-guest:verified")
        self.execute("docker", "save", "-o", "guest.tar", "osep0027-guest:verified", seconds=120)
        self.report["image_manifest"] = IMAGE.split("@")[1]
        self.report["guest_config"] = verify_guest_tar(self.root / "guest.tar", checked["config"])
        self.report["guest_tar_sha256"] = sha(self.root / "guest.tar")
        self.finish()
        self.begin("stack")
        (self.root / "api").write_text(secrets.token_hex(32))
        (self.root / "started").touch(exist_ok=False)
        inotify = Path("/proc/sys/fs/inotify/max_user_instances")
        (self.root / "inotify").write_bytes(inotify.read_bytes())
        self.execute("bash", self.start, "up", extra=self.stack_env(), seconds=2100)
        self.finish()

    def node(self):
        self.begin("node")
        nodes = json.loads(self.kube("get", "nodes", "-o", "json"))["items"]
        require(len(nodes) == 1 and nodes[0]["metadata"]["name"] == NODE)
        labels = nodes[0]["metadata"]["labels"]
        require(all(labels.get(k) == "true" for k in ("sandbox.fast.io/kvm", "fast-sandbox.io/firecracker-node")))
        self.execute("docker", "exec", NODE, "sh", "-ec", "test -c /dev/kvm && test -c /dev/net/tun")
        require(self.execute("findmnt", "-no", "FSTYPE", "--mountpoint", STATE, read=True).strip() == b"xfs")
        binary = "/opt/fast-sandbox/firecracker/firecracker"
        line = self.execute("docker", "exec", NODE, binary, "--version", read=True).decode().splitlines()[0]
        require(re.fullmatch(r"Firecracker v[0-9]+[.][0-9]+[.][0-9]+", line))
        self.report["firecracker"] = line
        # Record actual image identities even when the integration harness uses tags.
        images = {}
        for name, obj in (("node", NODE), ("store", STORE)):
            image = self.execute("docker", "inspect", "--type", "container", "--format",
                                 "{{.Image}}", obj, read=True).decode().strip()
            require(re.fullmatch("sha256:[0-9a-f]{64}", image))
            images[name] = image
        self.report["runtime_images"] = images
        self.report["node_failure_step"] = "pool-uid"
        self.uid = self.pool_request("get", "-o", "jsonpath={.metadata.uid}").decode()
        require(re.fullmatch(r"[0-9a-f-]{36}", self.uid))
        self.report["node_failure_step"] = "server-config"
        self.config.write_bytes(self.kube("-n", "opensandbox-system", "exec", "deploy/opensandbox-server",
                                          "--", "cat", "/etc/opensandbox/config.toml"))
        config = tomllib.loads(self.config.read_text())
        require(config["server"]["api_key"] == (self.root / "api").read_text())
        require(config["kubernetes"]["fastpath_wait_ready_seconds"] == 30)
        del self.report["node_failure_step"]
        self.finish()

    def recipe(self, *options):
        folder = self.root / self.stage
        cmd = [sys.executable, "-IB", self.checks / "envd-only.py", "--run-id", "ci-" + secrets.token_hex(8),
               "--context", CONTEXT, "--namespace", NS, "--control-plane-namespace", "opensandbox-system",
               "--pool", POOL, "--pool-uid", self.uid, "--server-url", SERVER,
               "--gateway-url", "http://127.0.0.1:18081", "--source-image", IMAGE,
               "--publish", "s3://sandbox-images/publish", "--publish-secret-ref", "sandbox-oss-credentials",
               "--server-config", self.config, "--evidence-dir", folder, "--trusted-management-only",
               "--dedicated-source-repository", *options]
        rc = self.execute(*cmd, extra={"E9_NATIVE_API_KEY": (self.root / "api").read_text()}, seconds=1000, check=False)
        data = json.loads((folder / "result.json").read_bytes())
        if rc:
            self.report["e9_failure_step"] = safe_step(data.get("first_failure", {}).get("step"))
            self.report["e9_cleanup_confirmed"] = data.get("cleanup_confirmed") is True
        require(rc == 0 and data["result"] == "PASS" and data["cleanup_confirmed"] is True)
        require(data["source"]["envd_sha256"] == ENVD and data["template_retained"] is True)
        return data

    def template(self):
        self.begin("template")
        result = self.recipe("--build-only")
        self.template_id = result["template_id"]
        require(re.fullmatch(r"tpl-[a-z0-9-]{1,59}", self.template_id))
        self.digest = result["artifact_digest"].removeprefix("sha256:")
        require(re.fullmatch(r"[0-9a-f]{64}", self.digest))
        self.report.update(template_digest=self.digest, envd_sha256=ENVD)
        self.finish()
        if self.mode == "hot":
            self.begin("prewarm")
            pool = self.pool()
            require(not pool["spec"].get("warmImages"))
            patch = [{"op": "test", "path": "/metadata/resourceVersion", "value": pool["metadata"]["resourceVersion"]},
                     {"op": "add", "path": "/spec/warmImages", "value": [self.template_id]}]
            self.pool_request("patch", "--type=json", "-p", json.dumps(patch))
            until = time.monotonic() + 300
            while not warm(self.pool(), self.template_id):
                require(time.monotonic() < until)
                time.sleep(2)
            self.finish()
            self.begin("restores")
            proof = self.recipe("--existing-template", self.template_id, "--restore-mode", "warm")
            require(proof["restores"] == "PASS" and proof["template_id"] == self.template_id
                    and proof["artifact_digest"].removeprefix("sha256:") == self.digest)
            self.finish()

    def cache(self):
        pool = self.pool()
        hot = self.mode == "hot"
        if hot:
            require(warm(pool, self.template_id))
        else:
            require(not pool["spec"].get("warmImages") and not pool["status"].get("warmImages"))
            require(not json.loads(self.kube("-n", NS, "get", "sandboxes.sandbox.fast.io", "-o", "json"))["items"])
        generation = pool["metadata"]["generation"]
        require(type(generation) is int and generation >= 1)
        if not hot:
            require(generation == 1)
        proof = self.observe_cache()
        require(proof["manifest"] == (self.digest if hot else "absent"))
        return {**proof, "state": self.mode, "generation": generation, "prewarmed": hot}

    def observe_cache(self):
        # E9 has checked spec.indexKey == template ID and the pinned spec.image.
        # The pinned runtime keys images by SHA-256 of the template ID.
        # A failed docker exec or missing state root is never a cold hit.
        key = hashlib.sha256(self.template_id.encode()).hexdigest()
        script = r'''
        cd /var/lib/fast-sandbox/firecracker
        test -r . && test -x . || exit 2
        if [ -e images ] || [ -L images ]; then
            test -d images && test -r images && test -x images || exit 2
            if [ -e "images/$1" ] || [ -L "images/$1" ]; then
                test -s "images/$1/manifest.json" || exit 2
                sha256sum "images/$1/manifest.json"
                exit
            fi
        fi
        echo absent
        '''
        observed = self.execute("docker", "exec", NODE, "sh", "-ec", script, "cache", key, read=True)
        value = observed.decode().strip()
        if value != "absent":
            require(value == f"{self.digest}  images/{key}/manifest.json")
            value = self.digest
        return {"key_sha256": key, "manifest": value, "template_digest": self.digest}

    def post_cache(self):
        self.begin("post_cache")
        proof = self.observe_cache()
        self.report["cache_after_verifier"] = proof
        require(proof["key_sha256"] == self.cache_proof["key_sha256"])
        if self.mode == "hot" or self.report["first-sdk-loop"] == "PASS":
            require(proof["manifest"] == self.digest)
        self.finish()

    def prepare(self):
        self.begin("install")
        config = tomllib.loads(self.config.read_text())["server"]
        name = "max_sandbox_timeout_seconds"
        timeout = {"server_sha": REVISIONS["SERVER"], "config_mount": "/etc/opensandbox/config.toml",
                   "server." + name: {"present": name in config, "value_seconds": config.get(name)}}
        versions = {"opensandbox_commit": REVISIONS["SHIM"], "native_server_commit": REVISIONS["SERVER"],
                    "fast_sandbox_commit": REVISIONS["FSB"], "host_kernel": platform.release(),
                    "firecracker_version": self.report["firecracker"], "template_digest": self.digest,
                    "envd_version": "0.8.0", "envd_sha256": ENVD,
                    "envd_commit": "f32ee8a2a50052f32e3632ceb451111a98dd5104"}
        self.cache_proof = self.cache()
        self.venv = self.root / "sdk"
        shim = self.root / "e2b-lab"
        self.report.update(shim_sha256=sha(shim), python_sha256=sha(Path(sys.executable).resolve()))
        spec = {"native_url": SERVER + "/v1", "shim_binary": str(shim), "shim_sha256": self.report["shim_sha256"],
                "native_template_id": self.template_id, "timeout_max_seconds": 3600,
                "native_timeout_receipt": str(write(self.root / "timeout.json", timeout)),
                "default_user": "ubuntu", "context": CONTEXT, "namespace": NS, "runtime_nodes": [NODE],
                "compat_prefix": "/compat/e2b/",
                "process_mode": "serve", "listen_ports": {"adapter": 18084, "router": 18085},
                "cache_state": self.mode, "cache_receipt": str(write(self.root / "cache.json", self.cache_proof)),
                "version_receipt": str(write(self.root / "version.json", versions)), "versions": versions,
                "audit_files": [str(self.work / "gen/kind-cluster.yaml")]}
        source = write(self.root / "spec.json", spec)
        self.report["compat_prefix"] = spec["compat_prefix"]
        self.execute(sys.executable, "-IS", self.install, "prepare", "--wheelhouse", self.root / "wheels",
                     "--venv", self.venv, "--python-sha256", self.report["python_sha256"],
                     "--spec", source, "--spec-sha256", sha(source),
                     extra={"E10_EXPECTED_CACHE_STATE": self.mode}, seconds=180)
        self.finish()

    def verify(self):
        self.begin("cache")
        require(self.cache() == self.cache_proof)
        self.report["cache_observed"] = self.cache_proof
        self.finish()
        self.begin("kvm_recheck")
        self.probe_kvm(before_sdk=True)
        self.finish()
        self.begin("sdk")
        output = self.root / "results"
        rc = self.execute("bash", self.checks / "verify/e2b-compat.sh", "--spec", self.venv / "run.json",
                          "--output", output, seconds=1120, check=False,
                          extra={"E2B_COMPAT_VERIFY": "1", "E10_PYTHON": str(self.venv / "e10-python"),
                                 "E10_EXPECTED_CACHE_STATE": self.mode,
                                 "E10_NATIVE_API_KEY": (self.root / "api").read_text()})
        self.report["verifier_exit"] = rc
        self.finish("FAIL" if rc not in (0, 2) else "NOT_RUN")
        self.begin("summary")
        source = output / "results.json"
        target = self.public / "gate/summary.json"
        self.report["verifier_diagnostics"] = "unavailable"
        self.report["lifecycle_observations"] = "unavailable"
        data, checksum = read_results(source)
        self.report["verifier_diagnostics"] = verifier_diagnostics(data)
        self.report["lifecycle_observations"] = lifecycle_observations(data)
        self.execute(sys.executable, "-IS", self.install, "summary", "--source", source, "--target", target,
                     "--install-report", self.venv / "install.json", "--cache-state", self.mode)
        summary = json.loads(target.read_bytes())
        require(checksum == summary["results_sha256"] == sha(source))
        self.report["first_sdk_loop"] = first_details(data["cases"]["first-sdk-loop"])
        self.report["truncated"] = "report_truncated" in data
        self.report["counts"] = summary["counts"]
        self.report["gate"] = summary["result"]
        for case in ("first-sdk-loop", "operator-cleanup"):
            self.report[case] = summary["cases"][case]["result"]
        print("SDK outcomes", json.dumps(self.report["counts"]), flush=True)
        for case, row in summary["cases"].items():
            if row["result"] == "FAIL":
                print(case + " FAIL", flush=True)
        require({"PASS": 0, "FAIL": 1, "NOT_RUN": 2}[summary["result"]] == rc)
        self.report["steps"]["sdk"] = summary["result"]
        self.finish()
        self.post_cache()
        # A partial matrix, unavailable receipt or cleanup error is never green.
        return rc

    def run(self):
        self.root.mkdir(mode=0o700)
        self.public.mkdir(mode=0o700)
        self.host()
        self.provision()
        self.node()
        self.template()
        self.prepare()
        return self.verify()

    def cleanup(self):
        if self.output.exists():
            self.report = json.loads(self.output.read_bytes())
        else:
            self.public.mkdir(mode=0o700, exist_ok=True)
        self.begin("cleanup")
        if not (self.root / "started").is_file():
            self.finish("NOT_RUN")
            return 0
        require(sha(self.start) == self.report["rendered_script_sha256"])
        rc = self.execute("bash", self.start, "down", extra=self.stack_env(), seconds=245, check=False)
        containers = self.execute("docker", "ps", "-a", "--format", "{{.Names}}", read=True).decode().splitlines()
        self.report["lab_containers_absent"] = not containers
        self.report["xfs_unmounted"] = not os.path.ismount(STATE)
        backup = self.root / "inotify"
        current = Path("/proc/sys/fs/inotify/max_user_instances")
        self.report["inotify_restored"] = backup.is_file() and backup.read_bytes() == current.read_bytes()
        require(rc == 0 and self.report["lab_containers_absent"] and self.report["xfs_unmounted"]
                and self.report["inotify_restored"])
        self.finish()
        return 0


def read_results(source):
    # Read one bounded snapshot. Only the validated export can grant verdicts.
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs))
        return result

    require(source.is_file() and not source.is_symlink())
    with source.open("rb") as stream:
        raw = stream.read((1 << 20) + 1)
    require(len(raw) <= 1 << 20)
    data = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(data, dict) and isinstance(data.get("cases"), dict))
    return data, hashlib.sha256(raw).hexdigest()


def failure_label(row):
    reason = row.get("reason")
    if not isinstance(reason, str):
        return "other"
    return {
        "Linux/amd64 required": "platform",
        "accessible KVM required": "kvm-access",
        "pinned SDK required": "sdk-version",
        "native credential required": "native-credential",
        "resource ID": "resource-id",
        "CI cache state mismatch": "cache-state",
        "shim binary required": "shim-binary",
        "shim digest mismatch": "shim-digest",
        "pinned envd required": "envd-version",
        "profile maximum exceeds native limit": "native-timeout",
        "shadowed SDK": "sdk-origin",
        "SDK source mismatch": "sdk-source",
        "unexpected SDK version": "sdk-version",
        "duplicate installed distribution": "duplicate-package",
        "dependency runtime": "dependency-runtime",
        "pip report version": "pip-version",
        "pinned SDK wheel required": "sdk-wheel",
        "pip report differs from wheel lock": "install-receipt",
        "installed set differs from wheel lock": "installed-packages",
        "shim exited": "shim-exit",
        "listener readiness timeout": "listener-timeout",
        "first command result": "first-command",
        "HTTP body limit": "http-body-limit",
        "native allocation missing": "native-missing",
        "native ownership mismatch": "native-owner",
        "native case mismatch": "native-case",
        "native allocation not Running": "native-state",
        "CR UID format": "cr-uid",
        "native CR missing": "cr-missing",
        "native interval observation": "native-interval",
        "unclamped native interval": "native-ttl",
        "runtime UID required": "runtime-uid",
        "unconfigured runtime node": "runtime-node",
        "exactly one node must contain both running UID paths": "runtime-location",
        "VMM identity": "vmm-identity",
        "native observation failed": "native-observation",
        "runtime observer failed": "runtime-observer",
        "running VMM positive control": "running-vmm",
        "private directory required": "private-directory",
        "first file roundtrip": "file-roundtrip",
        "first SDK kill acceptance": "kill",
        "late resource release": "release-late",
        "resource release observation budget": "release-timeout",
        "raw create status": "raw-create-status",
    }.get(reason, "other")


def verifier_diagnostics(data):
    # Keep only known SDK and observer exception names. Messages, paths,
    # payloads and credentials stay in the private results file.
    allowed = (
        "SandboxException", "TimeoutException", "InvalidArgumentException", "NotEnoughSpaceException",
        "NotFoundException", "FileNotFoundException", "SandboxNotFoundException", "SandboxNotRunningException",
        "SandboxUnreachableException", "AuthenticationException", "RateLimitException", "ServiceBusyException",
        "CommandExitException", "TemplateException", "Exception",
        "ConnectError", "ConnectTimeout", "ReadTimeout", "ReadError", "WriteError",
        "RemoteProtocolError", "LocalProtocolError",
        "CalledProcessError", "TimeoutExpired", "URLError", "JSONDecodeError", "KeyError",
        "PackageNotFoundError", "RunInterrupted", "CheckFailed", "ConnectionError", "TimeoutError",
        "FileNotFoundError", "PermissionError", "OSError", "ImportError", "ModuleNotFoundError",
    )
    result = {}
    for name in ("preflight", "first-sdk-loop", "raw-default", "raw-sixty", "runner_failure"):
        row = data.get(name) if name == "runner_failure" else data["cases"].get(name)
        if not isinstance(row, dict) or (name != "runner_failure" and row.get("result") != "FAIL"):
            continue
        error = row.get("error_type")
        entry = {"error_type": error if error in allowed else "other", "check": failure_label(row)}
        if name == "runner_failure":
            phase = row.get("phase")
            phases = ("preflight", "sdk-import", "shim-setup", "functional", "shim-stop")
            entry["phase"] = phase if phase in phases else "other"
        if name == "first-sdk-loop":
            entry["step"] = first_details(row).get("step", "other")
        if name in ("raw-default", "raw-sixty") and type(row.get("http")) is int and 100 <= row["http"] <= 599:
            entry["http"] = row["http"]
        result[name] = entry
    return result


def lifecycle_observations(data):
    # This projection has no verdict authority. Only fixed keys and bounded
    # primitives from the first observation may leave the private report.
    def section(row, timings=(), signed=(), statuses=(), booleans=()):
        if not isinstance(row, dict):
            return {"availability": "unavailable"}
        if row.get("result") == "NOT_RUN":
            return {"availability": "not_run"}
        result = {}
        for key in timings + signed:
            value = row.get(key)
            lower = -1200 if key in signed else 0
            if type(value) in (int, float) and lower <= value <= 1200 and math.isfinite(value):
                result[key] = value
        for key in statuses:
            value = row.get(key)
            if type(value) is int and 100 <= value <= 599:
                result[key] = value
        for key in booleans:
            if type(row.get(key)) is bool:
                result[key] = row[key]
        return {"availability": "recorded" if result else "unavailable", **result}

    result = {}
    cases = data["cases"]
    for mode in ("sdk-delete", "native-delete", "expiry"):
        parent = cases.get(mode)
        trigger = section(parent, ("response_s",))
        if mode == "expiry":
            trigger = {"availability": "not_applicable"}
        row = cases.get(mode + "-route")
        observations = row.get("observations") if isinstance(row, dict) else None
        first = observations[0] if isinstance(observations, list) and observations else None
        route = section(first, ("after_trigger_s", "command_after_trigger_s"),
                        statuses=("http", "command_http"))
        if isinstance(row, dict) and row.get("result") == "NOT_RUN":
            route = {"availability": "not_run"}
        if isinstance(first, dict) and route["availability"] == "recorded":
            for key in ("file_class", "command_class"):
                if first.get(key) in ("confirmed_missing", "not_ready", "state_unconfirmed"):
                    route[key] = first[key]
        row = cases.get(mode + "-stream-close")
        stream = section(row, ("observed_close_wait_s", "stream_lifetime_s", "expiry_uncertainty_s"),
                         signed=("close_after_trigger_s",), booleans=("stream_finished",))
        if isinstance(row, dict) and stream["availability"] != "not_run":
            if "stream_error_type" in row:
                error = row["stream_error_type"]
                allowed = ("SandboxException", "TimeoutException", "NotFoundException", "SandboxNotFoundException",
                           "SandboxNotRunningException", "SandboxUnreachableException", "AuthenticationException",
                           "RateLimitException", "ServiceBusyException", "CommandExitException", "ConnectionError",
                           "TimeoutError", "ConnectError", "ConnectTimeout", "ReadTimeout", "ReadError", "WriteError",
                           "RemoteProtocolError", "LocalProtocolError")
                stream["stream_error_type"] = error if type(error) is str and error in allowed else "other"
                stream["availability"] = "recorded"
            if type(row.get("exit_code")) is int and -255 <= row["exit_code"] <= 255:
                stream["exit_code"] = row["exit_code"]
                stream["availability"] = "recorded"
        release = section(parent, ("convergence_s", "convergence_upper_s")) if mode == "expiry" else section(
            cases.get(mode + "-release"), ("first_observation_after_trigger_s", "confirmed_release_after_trigger_s"))
        result[mode] = {"trigger": trigger, "route": route, "stream": stream, "release": release}
    return result


def safe_step(name):
    if isinstance(name, str) and re.fullmatch(
            r"preflight|source-image|template-(?:create|build|cr|warm-state)|"
            r"instance-[12]-(?:create|ready|endpoint|health|first-init|binary|metrics-(?:own|missing|wrong|peer))", name):
        return name
    return "other"


def check_hosted(env):
    require(env.get("GITHUB_ACTIONS") == "true" and env.get("HOSTED_RUNNER") == "github-hosted")
    require(env.get("GITHUB_EVENT_NAME") in ("push", "workflow_dispatch"))
    require(env.get("GITHUB_REPOSITORY") == "hpliStartAgain/OpenSandbox")
    require(env.get("GITHUB_ACTOR") == env.get("GITHUB_TRIGGERING_ACTOR") == "hpliStartAgain")
    require(env.get("GITHUB_REF") == "refs/heads/ci/osep0027-e10d-hosted-kvm")
    require(re.fullmatch("[0-9a-f]{40}", env["GITHUB_SHA"]) and Path(env["RUNNER_TEMP"]).is_absolute())
    require(platform.system() == "Linux" and platform.machine() == "x86_64" and platform.python_version() == "3.12.16")


def main():
    os.umask(0o077)
    check_hosted(os.environ)
    action, mode = sys.argv[1:]
    require(action in ("run", "clean") and mode in ("hot", "cold"))
    lab = Lab(Path(os.environ["RUNNER_TEMP"]).resolve(strict=True), mode)
    try:
        return lab.run() if action == "run" else lab.cleanup()
    except Exception as error:
        # Only a fixed category and the last lab stage number leave the runner.
        if lab.stage:
            lab.report.setdefault("failure", lab.stage)
            if lab.stage == "stack" and (lab.root / "private.log").exists():
                with (lab.root / "private.log").open("rb") as log:
                    for line in log:
                        match = re.search(rb"==> \[([0-9]{1,2})\]", line)
                        if match:
                            lab.report["stack_stage"] = int(match[1])
            if isinstance(error, subprocess.CalledProcessError):
                lab.report["command_exit"] = error.returncode
            if "stack_stage" in lab.report:
                print("Last integration stage", lab.report["stack_stage"])
                if lab.stage == "stack" and lab.report["stack_stage"] == 21:  # pool_up in the pinned harness
                    lab.observe_pool_failure()
            if "e9_failure_step" in lab.report:
                print("Template check failed at", lab.report["e9_failure_step"])
            lab.finish("FAIL")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
