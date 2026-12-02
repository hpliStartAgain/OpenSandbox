# Copyright 2026 The OpenSandbox Authors
# SPDX-License-Identifier: Apache-2.0

"""Local evidence recording and failure cases for the T17 verifier."""

import hashlib
import json
import unittest
from pathlib import Path

from test_credential_bound import BASH, HAVE_JQ, HAVE_OPENSSL, ShellCase


@unittest.skipUnless(BASH and HAVE_JQ and HAVE_OPENSSL, "needs bash>=4, jq and openssl")
class ProbeEvidenceTest(ShellCase):
    def test_local_and_both_guest_hashes_must_match(self):
        source_image = "sha256:" + "a" * 64
        digest = hashlib.sha256(b"offline fixture bytes").hexdigest()
        script = r'''
IMG_EGRESS=localhost/opensandbox/egress:t17-h2-acceptance
source "$SCRIPT_DIR/verify/credential-bound.sh"
CB_WORK_DIR="$WORK"; CB_H2_REPORT="$WORK/evidence"; LOGS_DIR="$WORK"; IMG_EGRESS=fixture
: > "$CB_H2_REPORT"
fail() { echo "$*" >&2; exit 1; }
docker() {
    if [[ "$1" == image ]]; then
        [[ "$*" == 'image inspect --format {{.Id}} fixture' ]] || return 1
        echo "$IMAGE_ID"
    else
        [[ "$*" == *"--network none"* && "${@: -2:1}" == "$IMAGE_ID" ]] || return 1
        printf 'offline fixture bytes'
    fi
}
osb_api() {
    local guest="$3"
    if [[ "$1 $2" == 'file upload' ]]; then
        cp "$4" "$WORK/$guest.pyz" || return 1
        if [[ "$guest" == "$DAMAGED" ]]; then printf X >> "$WORK/$guest.pyz"; fi
    else
        [[ "$1 $2" == 'command run' && "${!#}" == "$CB_GUEST_DIR/h2.pyz" ]] || return 1
        python3 -c "${@: -2:1}" "$WORK/$guest.pyz"
    fi
}
cb_h2_upload_clients guestA guestB
'''
        for damaged in ("neither", "guestA", "guestB"):
            with self.subTest(damaged=damaged):
                proc = self.sourced(script, check=False, IMAGE_ID=source_image, DAMAGED=damaged)
                report = Path(self.work, "evidence").read_text()
                if damaged == "neither":
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(json.loads(report)["guestZipapp"], {
                        "sourceImageID": source_image, "runnerSHA256": digest,
                        "guestASHA256": digest, "guestBSHA256": digest})
                else:
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn("mismatch in " + damaged, proc.stderr)
                    self.assertEqual(report, "")

    def test_only_attributed_clean_probe_can_be_recorded_for_reuse(self):
        script = r'''
IMG_EGRESS=localhost/opensandbox/egress:t17-h2-acceptance
source "$SCRIPT_DIR/verify/credential-bound.sh"
CB_H2_REPORT="$WORK/evidence"; CB_RESULT="$RECEIPT"; CB_RC=0
CB_ORIGIN_LEAF="$PIN"; CB_PROBE_TAG=ac6-2-1
: > "$CB_H2_REPORT"
cb_h2_fixture() { return 0; }
cb_sandbox_uid() { echo "$UID_READBACK"; }
cb_source_ip() { [[ "${2:-$UID_READBACK}" == "$UID_READBACK" ]] && echo 10.0.0.3; }
cb_on_pod() { CB_POD_UID=pod; [[ "$2" == "$CB_POD_UID" ]]; }
fail() { echo "$*" >&2; exit 1; }
cb_ac6_reused sandbox-c old 10.0.0.3 pod
'''
        pin = "a" * 64
        receipt = {"ok": True, "verified": True, "leaf_sha256": pin, "private": "unreported",
                   "last": {"status": 200,
                            "origin": {"tag": "ac6-2-1", "cred": "absent", "credential_headers": []}}}
        cases = [("valid", "new", ()), ("same-uid", "old", ()), ("wrong-leaf", "new", ("leaf_sha256", "b" * 64)),
                 ("missing-headers", "new", ("credential_headers", None)),
                 ("has-header", "new", ("credential_headers", ["x-api-key"])),
                 ("unexpected-credential", "new", ("cred", "unexpected")),
                 ("wrong-probe", "new", ("tag", "ac6-2-3"))]
        for name, uid, change in cases:
            with self.subTest(name=name):
                candidate = json.loads(json.dumps(receipt))
                if change:
                    target = candidate if change[0] == "leaf_sha256" else candidate["last"]["origin"]
                    if change[1] is None:
                        del target[change[0]]
                    else:
                        target[change[0]] = change[1]
                proc = self.sourced(script, check=False, PIN=pin, RECEIPT=json.dumps(candidate), UID_READBACK=uid)
                report = Path(self.work, "evidence").read_text()
                if name == "valid":
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(json.loads(report), {
                        "ac6": "PASS", "predecessorUID": "old", "successorUID": "new",
                        "successorSandboxId": "sandbox-c", "reusedAddress": "10.0.0.3", "fastletPodUID": "pod",
                        "observedLeafSHA256": pin, "pinnedOriginLeafSHA256": pin, "verified": True,
                        "originStatus": 200, "originTag": "ac6-2-1", "originCredential": "absent",
                        "originCredentialHeaders": []})
                else:
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertEqual(report, "")
