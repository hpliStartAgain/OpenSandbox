# Copyright 2026 The OpenSandbox Authors
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash

cb_h2_upload_clients() { # <A id> <B id>
	local bundle="$CB_WORK_DIR/h2.pyz" runner image_id id observed
	local readbacks=()
	image_id="$(docker image inspect --format '{{.Id}}' "$IMG_EGRESS")" || fail "T17: cannot inspect the bundle source image"
	[[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "T17: invalid bundle source image ID"
	docker run --rm --network none --entrypoint python3 -v "$CB_SELF_DIR:/verify:ro" \
		"$image_id" /verify/credential-bound-h2-bundle.py > "$bundle" || fail "T17: could not bundle guest H2 client"
	[[ -s "$bundle" ]] || fail "T17: guest H2 client bundle is empty"
	runner="$(openssl dgst -sha256 < "$bundle" | awk '{print $NF}')" || fail "T17: cannot hash guest H2 client bundle"
	[[ "$runner" =~ ^[a-f0-9]{64}$ ]] || fail "T17: invalid runner H2 client SHA-256"
	for id in "$1" "$2"; do
		osb_api file upload "$id" "$bundle" "$CB_GUEST_DIR/h2.pyz" >/dev/null 2>>"$LOGS_DIR/cb-guest.err" \
			|| fail "T17: guest H2 client upload failed for $id"
		observed="$(osb_api command run "$id" -o raw -- python3 -c \
			'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' \
			"$CB_GUEST_DIR/h2.pyz" 2>>"$LOGS_DIR/cb-guest.err")" || fail "T17: cannot hash uploaded H2 client in $id"
		[[ "$observed" == "$runner" ]] || fail "T17: uploaded H2 client SHA-256 mismatch in $id"
		readbacks+=("$observed")
	done
	jq -nc --arg image "$image_id" --arg runner "$runner" --arg a "${readbacks[0]}" --arg b "${readbacks[1]}" \
		'{guestZipapp:{sourceImageID:$image,runnerSHA256:$runner,guestASHA256:$a,guestBSHA256:$b}}' >> "$CB_H2_REPORT"
}

cb_h2_record_reuse() { # <predecessor uid> <candidate id> <candidate uid> <installed address>
	jq -ce --arg prev "$1" --arg id "$2" --arg uid "$3" --arg ip "$4" \
		--arg pod "$CB_POD_UID" --arg pin "$CB_ORIGIN_LEAF" --arg tag "$CB_PROBE_TAG" '
		select(($prev | length > 0) and ($uid | length > 0) and $prev != $uid and ($pod | length > 0)
			and ($pin | test("^[a-f0-9]{64}$")) and .ok == true and .verified == true
			and .leaf_sha256 == $pin and .last.status == 200 and .last.origin.cred == "absent"
			and .last.origin.credential_headers == [] and .last.origin.tag == $tag and ($tag | test("^ac6-[1-4]-[1-9][0-9]*$")))
		| {ac6:"PASS",reusedAddress:$ip,predecessorUID:$prev,successorSandboxId:$id,successorUID:$uid,fastletPodUID:$pod,
		   pinnedOriginLeafSHA256:$pin,observedLeafSHA256:.leaf_sha256,verified:.verified,originStatus:.last.status,
		   originTag:.last.origin.tag,originCredential:.last.origin.cred,originCredentialHeaders:.last.origin.credential_headers}
	' <<< "$CB_RESULT" >> "$CB_H2_REPORT" || fail "T17: incomplete AC6 successor identity or origin evidence"
}
