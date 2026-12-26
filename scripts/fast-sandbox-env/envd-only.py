#!/usr/bin/env python3
# Copyright 2026 The OpenSandbox Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software distributed
# under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
# CONDITIONS OF ANY KIND, either express or implied. See the License for the
# specific language governing permissions and limitations under the License.

"""Explicit E9 action for an existing isolated environment; no infrastructure setup."""

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import tarfile
import time
import tomllib
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


MANIFEST = "sha256:8b462814d1f3a867404540f765ab29b10b7e79d335319cf25d827ca525e6ac06"
IMAGE_CONFIG = "sha256:92e52ecb240abc346becda680e6b5449de7185d730d75ff4801072e94f6de41e"
ENVD_SHA256 = "101e86ad3841eb289c4332c58f8d756b6f3bd0e166a98554cb687b7290bf7347"
SERVER_REV = "48b0ead2a0d2648ba22c877383e95a00c0b3648a"
ENTRYPOINT = ["/usr/local/bin/envd", "-isnotfc", "-no-cgroups", "-verbose"]
PROBE = "cmd://curl -fsS --max-time 2 http://127.0.0.1:49983/health"
LABEL = "osep0027-run"
POOL_CONDITIONS = ("InfraReady", "RegistryReady", "RuntimeReady", "CapacityAvailable")
KINDS = {"templates": "sandboxtemplates.sandbox.fast.io", "sandboxes": "sandboxes.sandbox.fast.io"}


class Failure(Exception):
    """Only locally authored, credential-free diagnostics are used as messages."""


def require(ok, message):
    if not ok:
        raise Failure(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def resource_id(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", value), "invalid-resource-id")
    return value


def loopback_url(value):
    parsed = urlsplit(value)
    require(parsed.scheme in ("http", "https") and parsed.hostname in ("127.0.0.1", "localhost", "::1"),
            "management-url-must-be-loopback-http-or-https")
    require(not (parsed.username or parsed.password or parsed.query or parsed.fragment) and parsed.path in ("", "/"),
            "management-url-must-be-an-origin")
    return value.rstrip("/")


def route_headers(endpoint, namespace, ident):
    # Only the loopback forward is contacted. Check the prototype's f1 routing
    # scope locally and leave signature verification to the ingress gateway.
    address = endpoint.get("endpoint", "")
    parsed = urlsplit(address if "://" in address else "http://" + address)
    require(parsed.scheme in ("http", "https") and parsed.hostname and parsed.path in ("", "/")
            and not (parsed.username or parsed.password or parsed.query or parsed.fragment),
            "unexpected-native-endpoint-shape")
    headers = endpoint.get("headers")
    require(isinstance(headers, dict) and len(headers) == 1, "native-route-header-required")
    name, route = next(iter(headers.items()))
    require(name.lower() == "opensandbox-ingress-to" and isinstance(route, str), "unexpected-native-route-header")
    expected = [base64.urlsafe_b64encode(value.encode()).decode().rstrip("=") for value in (namespace, ident)]
    fields = route.split(".")
    require(len(fields) == 6 and fields[:4] == ["f1", *expected, "49983"]
            and re.fullmatch(r"[0-9a-z]", fields[4]) and re.fullmatch(r"[A-Za-z0-9_-]{21}[AQgw]", fields[5]),
            "native-route-scope-mismatch")
    return headers


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class HTTP:
    def __init__(self, record):
        self.record = record
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def call(self, method, url, headers, body=None, expected=(200,), limit=1 << 20):
        request = Request(url, headers=headers, method=method,
                          data=None if body is None else json.dumps(body).encode())
        if body is not None:
            request.add_header("Content-Type", "application/json")
        started = time.monotonic()
        try:
            try:
                response = self.opener.open(request, timeout=10)
            except HTTPError as exc:
                response = exc
            with response:
                status = response.code
                data = response.read(limit + 1)
                response_headers = response.headers
        except (URLError, OSError, TimeoutError) as exc:
            self.record("http", "FAIL", method=method, error_type=type(exc).__name__)
            raise Failure("http-transport-error-possibly-accepted") from None
        # Never record URLs, request bodies, route headers or raw response bodies.
        details = {"method": method, "http_status": status, "elapsed_s": round(time.monotonic() - started, 3)}
        if status not in expected:
            details["response_sha256"] = digest(data)
            try:
                code = json.loads(data).get("code", "")
                if re.fullmatch(r"[A-Z][A-Z0-9_:]{0,100}", code):
                    details["api_error_code"] = code
            except (ValueError, AttributeError, TypeError):
                pass
        self.record("http", "PASS" if status in expected else "FAIL", **details)
        require(status in expected, f"http-unexpected-status-{status}")
        require(len(data) <= limit, "http-response-too-large")
        return status, response_headers, data


def command(args, timeout=60):
    try:
        result = subprocess.run(args, capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Failure(f"{args[0]}-{type(exc).__name__}") from None
    require(result.returncode == 0, f"{args[0]}-exit-{result.returncode}-diagnostic-sha256-{digest(result.stderr)}")
    return result.stdout


def check_image(image):
    command(["docker", "pull", "--platform", "linux/amd64", image], timeout=300)
    obj = json.loads(command(["docker", "image", "inspect", image]))[0]
    require((obj["Os"], obj["Architecture"]) == ("linux", "amd64"), "source-image-identity-mismatch")
    if obj["Id"] == MANIFEST:
        manifest = json.loads(command(["docker", "manifest", "inspect", image]))
        require(manifest.get("config", {}).get("digest") == IMAGE_CONFIG, "source-image-identity-mismatch")
    else:
        require(obj["Id"] == IMAGE_CONFIG, "source-image-identity-mismatch")
    require(obj.get("Config", {}).get("User", "") in ("", "0", "root"), "envd-daemon-requires-root")
    # Stopped container only: do not execute the source image's inherited entrypoint.
    name = "osep0027-inspect-" + secrets.token_hex(16)
    label = "osep0027.inspection=" + name
    try:
        cid = command(["docker", "create", "--name", name, "--label", label, "--entrypoint", ENTRYPOINT[0], image]).decode().strip()
        require(re.fullmatch(r"[a-f0-9]{12,64}", cid), "invalid-docker-container-id")
    except (Failure, KeyboardInterrupt, InterruptedError):
        found = command(["docker", "ps", "-aq", "--no-trunc", "--filter", "label=" + label, "--filter", "name=^/" + name + "$"]).decode().strip()
        if found:
            require(re.fullmatch(r"[a-f0-9]{12,64}", found), "ambiguous-docker-container-id")
            command(["docker", "rm", "-v", found])
        raise
    try:
        def read_file(path):
            data = command(["docker", "cp", f"{cid}:{path}", "-"], timeout=60)
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                members = [m for m in archive.getmembers() if m.isfile()]
                require(len(members) == 1, "source-file-copy-mismatch")
                return archive.extractfile(members[0]).read()
        require(digest(read_file("/usr/local/bin/envd")) == ENVD_SHA256, "source-envd-hash-mismatch")
        accounts = read_file("/etc/passwd").decode().splitlines()
        require(any(line.split(":")[0] == "ubuntu" and line.split(":")[5] == "/home/ubuntu" for line in accounts),
                "source-ubuntu-account-missing")
    finally:
        command(["docker", "rm", "-v", cid])
    return {"manifest": MANIFEST, "config": IMAGE_CONFIG, "envd_sha256": ENVD_SHA256}


class Run:
    def __init__(self, args):
        self.args = args
        self.step = "preflight"
        self.started = time.monotonic()
        self.http = HTTP(self.record)
        self.ids = {"templates": set(), "sandboxes": set()}
        self.ambiguous_create = None
        self.mutated = False
        self.result = {"run_id": args.run_id, "result": "NOT_RUN", "restores": "NOT_RUN",
                       "restore_mode": "build-only" if args.build_only else args.restore_mode or "unconstrained",
                       "cleanup": [], "template_retained": False}

    def record(self, step, result, **details):
        event = {"step": step, "result": result, "elapsed_s": round(time.monotonic() - self.started, 3), **details}
        with (self.args.evidence_dir / "events.jsonl").open("a") as output:
            output.write(json.dumps(event, sort_keys=True) + "\n")

    def kube(self, kind, name=None, selector=None, namespace=None):
        args = ["kubectl", "--context", self.args.context, "-n", namespace or self.args.namespace,
                "get", kind, "--request-timeout=10s", "-o", "json"]
        if name:
            args.extend([resource_id(name), "--ignore-not-found"])
        if selector:
            args.extend(["-l", selector])
        data = command(args, timeout=15)
        return json.loads(data) if data.strip() else None

    def api(self, method, path, body=None, expected=(200,)):
        headers = {"OPEN-SANDBOX-API-KEY": self.api_key, "X-Request-ID": self.args.run_id}
        status, _, data = self.http.call(method, self.args.server_url + path, headers, body, expected)
        return status, json.loads(data) if data else None

    def wait(self, name, seconds, check):
        deadline = time.monotonic() + seconds
        while True:
            require(time.monotonic() < deadline, name + "-deadline")
            value = check()
            require(time.monotonic() <= deadline, name + "-deadline")
            if value:
                return value
            time.sleep(0.5)

    def preflight(self):
        a = self.args
        resource_id(a.run_id)
        resource_id(a.namespace)
        resource_id(a.pool)
        resource_id(a.control_plane_namespace)
        require(a.context.startswith("kind-") and (a.pool_uid or a.pool not in ("default-pool", "firecracker-egress-pool", "firecracker-egress-resource-aware-pool")),
                "dedicated-kind-context-and-pool-required")
        require(a.trusted_management_only, "trusted-management-boundary-acknowledgement-required")
        a.server_url, a.gateway_url = loopback_url(a.server_url), loopback_url(a.gateway_url)
        image_parts = a.source_image.split("@")
        require(len(image_parts) == 2 and image_parts[1] == MANIFEST, "pinned-source-manifest-required")
        require(re.fullmatch(r"[a-z0-9.:-]+/[a-z0-9/_.-]+", image_parts[0]), "invalid-source-repository")
        require(a.dedicated_source_repository, "dedicated-source-repository-acknowledgement-required")
        publish = urlsplit(a.publish)
        require(publish.scheme == "s3" and publish.netloc and not (publish.query or publish.fragment or publish.username)
                and publish.path not in ("", "/"), "s3-publish-prefix-required")
        raw = a.server_config.read_bytes()
        config = tomllib.loads(raw.decode())
        k8s = config.get("kubernetes", {})
        require(not k8s.get("template_mitm_ca_secret"), "incompatible-template-mitm-ca-config-preserved")
        require(config.get("runtime", {}).get("type") in ("fsb", "kubernetes"), "native-fast-sandbox-server-required")
        require(k8s.get("namespace") == a.namespace and k8s.get("fastpath_resource_pool") == a.pool,
                "effective-server-namespace-or-pool-mismatch")
        require(re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", a.publish_secret_ref)
                and k8s.get("template_s3_publish_secret") == a.publish_secret_ref,
                "effective-server-s3-publish-secret-mismatch")
        self.api_key = os.environ.get("E9_NATIVE_API_KEY", "")
        require(self.api_key and not any(ord(c) < 32 or ord(c) == 127 for c in self.api_key), "native-api-key-required")
        self.result["server_config_sha256"] = digest(raw)
        self.result["server_prototype_required"] = SERVER_REV
        store = self.kube("configmaps", "fast-sandbox-artifact-store", namespace=a.control_plane_namespace)
        require(store and store.get("data", {}).get("store", "").rstrip("/") == a.publish.rstrip("/"),
                "native-publish-must-match-platform-artifact-store")
        _, schema = self.api("GET", "/openapi.json")
        schemas = schema.get("components", {}).get("schemas", {})
        model = schemas.get("CreateFsbTemplateRequest", {}).get("properties", {})
        require(model.get("injectExecd", {}).get("type") == "boolean" and model["injectExecd"].get("default") is True
                and "readiness" in model and "native" in model.get("format", {}).get("enum", []), "native-server-schema-mismatch")
        self.pool_ready()
        # A reused marker must never make previous work eligible for cleanup.
        for kind in KINDS:
            self.discover(kind)
            require(not self.ids[kind], "run-id-already-in-use")
        self.step = "source-image"
        self.result["source"] = check_image(a.source_image)
        self.record(self.step, "PASS", **self.result["source"])

    def pool_ready(self):
        pool = self.kube("sandboxpools.sandbox.fast.io", self.args.pool)
        require(pool is not None, "dedicated-pool-missing")
        if self.args.pool_uid:
            require(pool["metadata"]["uid"] == self.args.pool_uid, "dedicated-pool-uid-mismatch")
        status = pool.get("status", {})
        generation = pool["metadata"]["generation"]
        conditions = {c["type"]: c["status"] for c in status.get("conditions", [])
                      if c.get("observedGeneration") == generation}
        require(all(conditions.get(name) == "True" for name in POOL_CONDITIONS) and status.get("readyPods", 0) > 0,
                "dedicated-pool-not-ready")
        self.record("pool", "PASS", pool=self.args.pool, uid=pool["metadata"]["uid"], conditions={k: conditions[k] for k in POOL_CONDITIONS})
        return pool

    def create(self, kind, payload):
        self.mutated = True  # A lost response can still have created a resource.
        previous_ids = set(self.ids[kind])
        self.ambiguous_create = (kind, previous_ids)
        _, obj = self.api("POST", "/" + kind, payload, expected=(201,) if kind == "templates" else (202,))
        key = "templateId" if kind == "templates" else "id"
        ident = resource_id(obj.get(key))
        require(ident not in previous_ids, "native-create-returned-existing-id")
        self.ids[kind].add(ident)
        self.ambiguous_create = None
        self.record(self.step, "PASS", resource_id=ident)
        return ident

    def template(self):
        self.step = "template-create"
        payload = {"image": self.args.source_image, "entrypoint": ENTRYPOINT, "injectExecd": False,
                   "readiness": {"probe": PROBE, "warmupSeconds": 1}, "format": "native", "publish": self.args.publish,
                   "resourceLimits": {"cpu": "1", "memory": "512Mi", "disk": "4Gi"},
                   "metadata": {LABEL: self.args.run_id}}
        if self.args.existing_template:
            ident = resource_id(self.args.existing_template)
        else:
            ident = self.create("templates", payload)
        self.result["template_id"] = ident
        self.step = "template-cr"
        cr = self.wait("template-cr", 10, lambda: self.kube(KINDS["templates"], ident))
        spec = cr["spec"]
        require("execd" not in spec and "egressMitmCertificate" not in spec, "template-cr-execd-or-ca-projection")
        require(spec.get("indexKey") == ident and spec.get("entrypoint") == ENTRYPOINT
                and spec.get("readiness", {}).get("probe") == PROBE and spec["readiness"].get("warmupSeconds") == 1
                and spec.get("image") == self.args.source_image,
                "template-cr-recipe-mismatch")
        require(not spec.get("envs"), "template-cr-unexpected-baked-environment")
        require(spec.get("output", {}).get("format") == "native" and spec["output"].get("publish") == self.args.publish
                and spec["output"].get("publishSecretRef", {}).get("name") == self.args.publish_secret_ref,
                "template-cr-publication-mismatch")
        require(spec["output"].get("rootfsSize") == "4Gi" and spec.get("machine", {}).get("memory") == "512Mi"
                and str(spec["machine"].get("vcpu")) == "1", "template-cr-machine-mismatch")
        self.step = "template-build"
        def built():
            _, obj = self.api("GET", "/templates/" + ident)
            status = obj.get("status", {})
            if status.get("phase") == "Failed":
                self.record(self.step, "FAIL", resource_id=ident, diagnostic_sha256=digest(status.get("message", "").encode()))
                raise Failure("native-template-build-failed")
            return obj if status.get("phase") == "Succeeded" else None
        obj = self.wait("template-build", self.args.build_wait, built)
        cr = self.kube(KINDS["templates"], ident)
        require(obj.get("templateId") == ident and cr and cr["metadata"]["name"] == ident, "template-identity-mismatch")
        require("execd" not in cr["spec"] and "egressMitmCertificate" not in cr["spec"] and not cr["spec"].get("envs"),
                "completed-template-cr-runtime-injection")
        manifest = obj["status"].get("manifestRef", "")
        require(obj.get("injectExecd") is False and manifest.startswith(self.args.publish.rstrip("/") + "/"),
                "template-response-recipe-or-manifest-mismatch")
        require(cr["status"].get("phase") == "Succeeded" and cr["status"].get("manifestRef") == manifest,
                "template-api-cr-status-mismatch")
        artifact_digest = cr["status"].get("artifactDigest", "")
        require(re.fullmatch(r"(?:sha256:)?[a-f0-9]{64}", artifact_digest), "template-artifact-digest-missing")
        self.result.update(manifest_ref=manifest, artifact_digest=artifact_digest)
        if self.args.existing_template:
            self.result["template_retained"] = True
        self.record(self.step, "PASS", resource_id=ident, manifest_ref=manifest, artifact_digest=artifact_digest)
        return ident

    def check_warm_state(self, ident, ordinal):
        self.step = "template-warm-state"
        pool = self.pool_ready()
        generation = pool["metadata"]["generation"]
        configured = ident in pool["spec"].get("warmImages", [])
        warm = []
        for item in pool["status"].get("warmImages", []):
            if item.get("image") != ident:
                continue
            row = {k: item.get(k, 0) for k in ("observedGeneration", "desiredFastlets", "cachedFastlets",
                                               "pullingFastlets", "failedFastlets")}
            require(all(type(value) is int and value >= 0 for value in row.values()), "invalid-warm-image-count")
            if item.get("lastError"):
                row["last_error_sha256"] = digest(item["lastError"].encode())
            warm.append(row)
        ready = (configured and len(warm) == 1 and warm[0]["observedGeneration"] == generation
                 and warm[0]["cachedFastlets"] == warm[0]["desiredFastlets"] > 0
                 and not warm[0]["pullingFastlets"] and not warm[0]["failedFastlets"])
        state = "READY" if ready else "NOT_CONFIGURED" if not configured and not warm else "NOT_READY"
        self.result.update(template_warm_status=state, template_warm_state=warm, pool_generation=generation)
        self.record(self.step, state, resource_id=ident, ordinal=ordinal, mode=self.result["restore_mode"],
                    configured=configured, generation=generation, warm=warm)
        if self.args.restore_mode == "warm":
            require(ready, "template-not-warm")
        if self.args.restore_mode == "on-demand":
            require(state == "NOT_CONFIGURED", "template-prewarming-configured")

    def instance(self, template, ordinal):
        self.step = f"instance-{ordinal}-create"
        self.result["restores"] = "FAIL"
        ident = self.create("sandboxes", {"templateId": template, "timeout": 120,
                                         "extensions": {"poolRef": self.args.pool}, "metadata": {LABEL: self.args.run_id}})
        self.step = f"instance-{ordinal}-ready"
        def ready():
            _, obj = self.api("GET", "/sandboxes/" + ident)
            state = obj.get("status", {}).get("state")
            require(state not in ("Failed", "Terminated"), "native-sandbox-failed")
            cr = self.kube(KINDS["sandboxes"], ident)
            if not cr:
                return False
            require(cr["spec"].get("poolRef") == self.args.pool, "sandbox-wrong-pool")
            conditions = {c["type"]: c["status"] for c in cr.get("status", {}).get("conditions", [])}
            return (state == "Running" and conditions.get("Ready") == "True"
                    and cr["status"].get("observedGeneration") == cr["metadata"]["generation"])
        self.wait("sandbox-ready", 30, ready)
        self.record(self.step, "PASS", resource_id=ident)
        self.step = f"instance-{ordinal}-endpoint"
        _, endpoint = self.api("GET", f"/sandboxes/{ident}/endpoints/49983")
        headers = route_headers(endpoint, self.args.namespace, ident)
        self.step = f"instance-{ordinal}-health"
        base = self.args.gateway_url
        self.http.call("GET", base + "/health", headers, expected=tuple(range(200, 300)))
        self.record(self.step, "PASS", resource_id=ident, port=49983)
        self.step = f"instance-{ordinal}-first-init"
        token = secrets.token_urlsafe(32)
        _, response_headers, _ = self.http.call("POST", base + "/init", headers,
                                               {"accessToken": token, "defaultUser": "ubuntu"}, expected=(204,))
        require(response_headers.get("X-Envd-Version") == "0.8.0", "envd-version-mismatch")
        defaults = json.loads(response_headers.get("X-Envd-Defaults", "{}"))
        require(defaults.get("user") == "ubuntu" and defaults.get("fallback") is False, "envd-default-user-mismatch")
        self.record(self.step, "PASS", resource_id=ident)
        self.metrics(ordinal, headers, "own", token)
        self.metrics(ordinal, headers, "missing", None)
        self.metrics(ordinal, headers, "wrong", secrets.token_urlsafe(32))
        self.step = f"instance-{ordinal}-binary"
        _, _, binary = self.http.call("GET", base + "/files?" + urlencode({"path": "/usr/local/bin/envd", "username": "ubuntu"}),
                                      {**headers, "X-Access-Token": token}, limit=64 << 20)
        require(digest(binary) == ENVD_SHA256, "running-envd-hash-mismatch")
        self.record(self.step, "PASS", resource_id=ident, envd_sha256=ENVD_SHA256, envd_version="0.8.0", default_user="ubuntu")
        return headers, token

    def metrics(self, ordinal, headers, case, token):
        self.step = f"instance-{ordinal}-metrics-{case}"
        if token is not None:
            headers = {**headers, "X-Access-Token": token}
        expected = 200 if case == "own" else 401
        self.http.call("GET", self.args.gateway_url + "/metrics", headers, expected=(expected,))
        self.record(self.step, "PASS", http_status=expected)

    def discover(self, kind):
        cr_label = "metadata.sandbox.fast.io/" + LABEL if kind == "sandboxes" else LABEL
        for item in self.kube(KINDS[kind], selector=f"{cr_label}={self.args.run_id}")["items"]:
            require(item["metadata"].get("labels", {}).get(cr_label) == self.args.run_id, "cleanup-cr-ownership-mismatch")
            self.ids[kind].add(resource_id(item["metadata"]["name"]))
        page, last = 1, None
        while last is None or page <= last:
            query = urlencode({"metadata": urlencode({LABEL: self.args.run_id}), "pageSize": 200, "page": page})
            _, obj = self.api("GET", "/" + kind + "?" + query)
            pagination = obj["pagination"]
            pages = pagination["totalPages"]
            require(isinstance(pages, int) and pages >= 0 and pagination["page"] == page
                    and pagination["hasNextPage"] == (page < pages), "invalid-cleanup-pagination")
            require(last is None or last == pages, "cleanup-pagination-changed")
            last = pages
            for item in obj["items"]:
                require(item.get("metadata", {}).get(LABEL) == self.args.run_id, "cleanup-api-ownership-mismatch")
                self.ids[kind].add(resource_id(item["templateId" if kind == "templates" else "id"]))
            page += 1

    def cleanup(self, success):
        if not self.mutated:
            return True
        ok = True
        for kind in ("sandboxes", "templates"):
            try:
                self.discover(kind)
                if self.ambiguous_create and self.ambiguous_create[0] == kind:
                    require(self.ids[kind] - self.ambiguous_create[1], "cleanup-create-outcome-unresolved")
            except Exception as exc:
                ok = False
                details = {"error_type": type(exc).__name__}
                if isinstance(exc, Failure):
                    details["error"] = str(exc)
                self.result.setdefault("first_failure", {"step": "cleanup-discover-" + kind, **details})
                self.record("cleanup-discover-" + kind, "FAIL", **details)
            retain = kind == "templates" and success and ok and not self.args.delete_template
            for ident in sorted(self.ids[kind]):
                if kind == "templates" and ident == self.args.existing_template:
                    continue
                if retain:
                    self.result["template_retained"] = True
                    continue
                entry = {"kind": kind, "id": ident, "result": "FAIL"}
                try:
                    self.api("DELETE", f"/{kind}/{ident}", expected=(204, 404))
                    def absent():
                        status, _ = self.api("GET", f"/{kind}/{ident}", expected=(200, 404))
                        return status == 404 and self.kube(KINDS[kind], ident) is None
                    self.wait("cleanup-" + kind, 60, absent)
                    entry["result"] = "PASS"
                except Exception as exc:
                    ok = False
                    entry["error_type"] = type(exc).__name__
                    if isinstance(exc, Failure):
                        entry["error"] = str(exc)
                    self.result.setdefault("first_failure", {"step": "cleanup-" + kind, **entry})
                self.result["cleanup"].append(entry)
                self.record("cleanup", entry["result"], kind=kind, resource_id=ident,
                            **{k: v for k, v in entry.items() if k.startswith("error")})
        self.result["resource_ids"] = {k: sorted(v) for k, v in self.ids.items()}
        return ok

    def execute(self):
        success = False
        try:
            self.preflight()
            template = self.template()
            if self.args.build_only:
                self.check_warm_state(template, None)
            else:
                instances = []
                for ordinal in (1, 2):
                    self.check_warm_state(template, ordinal)
                    instances.append(self.instance(template, ordinal))
                # Recheck both positive controls after testing the peer token.
                for index, (headers, token) in enumerate(instances):
                    self.metrics(index + 1, headers, "peer", instances[1 - index][1])
                    self.metrics(index + 1, headers, "own", token)
                self.result["restores"] = "PASS"
            success = True
        except (Exception, KeyboardInterrupt) as exc:
            self.result["first_failure"] = {"step": self.step, "error_type": type(exc).__name__}
            if isinstance(exc, Failure):
                self.result["first_failure"]["error"] = str(exc)
            self.record(self.step, "FAIL", **{k: v for k, v in self.result["first_failure"].items() if k != "step"})
        finally:
            cleanup_ok = self.cleanup(success)
            self.result["result"] = "PASS" if success and cleanup_ok else "FAIL"
            self.result["cleanup_confirmed"] = cleanup_ok
            (self.args.evidence_dir / "result.json").write_text(json.dumps(self.result, indent=2, sort_keys=True) + "\n")
        return 0 if self.result["result"] == "PASS" else 1


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    for flag in ("run-id", "context", "namespace", "control-plane-namespace", "pool", "server-url", "gateway-url", "source-image", "publish", "publish-secret-ref"):
        result.add_argument("--" + flag, required=True)
    result.add_argument("--server-config", required=True, type=Path)
    result.add_argument("--pool-uid", help="Expected UID of the dedicated pool; required for a standard pool name")
    modes = result.add_mutually_exclusive_group()
    modes.add_argument("--build-only", action="store_true", help="Build and retain the template for prewarming")
    modes.add_argument("--existing-template", help="Verify a previously built template and its restores")
    result.add_argument("--restore-mode", choices=("warm", "on-demand"),
                        help="Require current prewarming or an unconfigured warm image before each restore")
    result.add_argument("--evidence-dir", required=True, type=Path)
    result.add_argument("--build-wait", default=600, type=int)
    result.add_argument("--trusted-management-only", action="store_true")
    result.add_argument("--dedicated-source-repository", action="store_true")
    result.add_argument("--delete-template", action="store_true")
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    os.umask(0o077)
    require(1 <= args.build_wait <= 1800, "invalid-build-wait")
    require(not (args.build_only and args.restore_mode), "build-only-cannot-select-restore-mode")
    require(not (args.delete_template and (args.existing_template or args.build_only)), "conflicting-template-lifecycle-options")
    args.evidence_dir.mkdir(parents=True, exist_ok=False)
    def terminate(signum, frame):
        raise InterruptedError("termination")
    signal.signal(signal.SIGTERM, terminate)
    return Run(args).execute()


if __name__ == "__main__":
    raise SystemExit(main())
