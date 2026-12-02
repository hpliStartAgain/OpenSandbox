# Copyright 2026 The OpenSandbox Authors
# SPDX-License-Identifier: Apache-2.0

# Only this checkout-local image name opts the runner into the private build.
cb_h2_fixture() {
	[[ "${IMG_EGRESS:-}" == localhost/opensandbox/egress:t17-h2-acceptance ]]
}

cb_h2_report_begin() { # <native|overlaybd> <template id>
	local dir
	dir="$(mktemp -d "$WORK/t17-$1.XXXXXX")"
	CB_H2_REPORT="$dir/evidence.jsonl"
	jq -nc --arg lane "$1" --arg template "$2" --arg image "$IMG_EGRESS" \
		'{status:"NOT_RUN",lane:$lane,templateId:$template,egressImage:$image}' > "$CB_H2_REPORT"
	log "T17 $1 evidence: $CB_H2_REPORT"
}

cb_h2_require_response() { # <credential code> <expected stream> <origin tag>
	cb_result_injected "$1" && jq -e --argjson id "$2" --arg tag "$3" \
		'.alpn == "h2" and .connects == 1 and (.socket_id | type == "string" and length > 0)
		 and (.local_port | type == "number" and . > 0) and (.leaf_sha256 | test("^[a-f0-9]{64}$"))
		 and .last.stream_id == $id and .last.origin.tag == $tag and .last.origin.credential_headers == ["x-api-key"]' <<<"$CB_RESULT" >/dev/null \
		|| fail "T17: missing verified H2 stream $2 with the expected origin credential and tag $3"
}

cb_h2_before_removal() { # <A id> <B id> <A code> <B code> <pod> <pod uid>
	local pod node ready_nodes image_id id
	pod="$(kubectl -n "$RESOURCE_NS" get pod "$5" -o json)" || fail "T17: cannot read Fastlet Pod"
	node="$(jq -er --arg uid "$6" 'select(.metadata.uid == $uid) | .spec.nodeName' <<<"$pod")" || fail "T17: Fastlet Pod replaced"
	image_id="$(jq -er --arg image "$IMG_EGRESS" 'select(any(.spec.containers[]; .name == "egress" and .image == $image))
		| .status.containerStatuses[] | select(.name == "egress") | .imageID | select(length > 0)' <<<"$pod")" || fail "T17: fixture image identity missing"
	ready_nodes="$(kubectl get nodes -o json | jq -ce --arg here "$node" '[.items[] |
		select(.status.nodeInfo.architecture == "amd64" and .status.nodeInfo.operatingSystem == "linux"
		   and any(.status.conditions[]; .type == "Ready" and .status == "True")) | .metadata.name] |
		select(length >= 2 and index($here) != null)')" || fail "T17: requires two Ready linux/amd64 nodes including the Fastlet node"
	[[ "$3" != "$4" ]] || fail "T17: expected distinct origin credential codes"
	jq -nc --argjson nodes "$ready_nodes" --arg node "$node" --arg pod "$6" --arg image "$image_id" \
		'{nodePlatform:"linux/amd64",readyNodes:$nodes,fastletNode:$node,fastletPodUID:$pod,imageID:$image}' >> "$CB_H2_REPORT"

	# Both ordinary guest templates have only Python's standard library. Bundle
	# the client and the pure-Python framing packages from the pinned fixture.
	docker run --rm --network none --entrypoint python3 -v "$CB_SELF_DIR:/verify:ro" \
		"$IMG_EGRESS" /verify/credential-bound-h2-bundle.py > "$CB_WORK_DIR/h2.pyz" || fail "T17: could not bundle guest H2 client"
	for id in "$1" "$2"; do
		osb_api file upload "$id" "$CB_WORK_DIR/h2.pyz" "$CB_GUEST_DIR/h2.pyz" >/dev/null 2>>"$LOGS_DIR/cb-guest.err" \
			|| fail "T17: guest H2 client upload failed"
	done
	cb_hold_start "$1" h2-a h2-goaway h2.pyz
	cb_hold_start "$2" h2-b h2-continue h2.pyz
	wait_for "T17: A response on stream 1" 60 cb_hold_read "$1" h2-a r1
	cb_h2_require_response "$3" 1 h2-a
	CB_H2_A_FIRST="$CB_RESULT"
	wait_for "T17: B response on stream 1" 60 cb_hold_read "$2" h2-b r1
	cb_h2_require_response "$4" 1 h2-b
	CB_H2_B_FIRST="$CB_RESULT"
	cb_on_pod "$1" "$6" && cb_on_pod "$2" "$6" || fail "T17: A and B are no longer colocated"
	osb_api command run "$1" -- test ! -e "$CB_GUEST_DIR/h2-a/r2.json" >/dev/null 2>>"$LOGS_DIR/cb-guest.err" \
		|| fail "T17: A's H2 client ended before the last-binding removal"
}

cb_h2_after_removal() { # <A id> <B id> <B code> <pod uid> <acknowledged revision>
	local notice
	wait_for "T17: A received a GOAWAY" 60 cb_hold_read "$1" h2-a r2
	cb_hold_same_socket "$CB_H2_A_FIRST" "$CB_RESULT" && jq -e \
		'.ok and .verified and .alpn == "h2" and .goaway.error_code == 0 and .goaway.last_stream_id == 1' <<<"$CB_RESULT" >/dev/null \
		|| fail "T17: A did not receive wire NO_ERROR GOAWAY(last_stream_id=1) on its original connection"
	notice="$CB_RESULT"
	cb_hold_release "$2" h2-b
	wait_for "T17: B response after A removal" 60 cb_hold_read "$2" h2-b r2
	cb_hold_same_socket "$CB_H2_B_FIRST" "$CB_RESULT" || fail "T17: B reconnected after A removal"
	cb_h2_require_response "$3" 3 h2-b
	cb_on_pod "$1" "$4" && cb_on_pod "$2" "$4" || fail "T17: sandbox placement changed during removal"
	jq -nc --argjson a "$CB_H2_A_FIRST" --argjson b "$CB_H2_B_FIRST" --argjson notice "$notice" \
		--argjson next "$CB_RESULT" --argjson rev "$5" \
		'{h2:"PASS",aFirst:$a.last.stream_id,bFirst:$b.last.stream_id,removedBindingRevision:$rev,
		  aGoAway:$notice.goaway,bNext:$next.last.stream_id,originProtocol:$next.last.origin.proto,
		  distinctOriginCredentialsVerified:true,sameSocketsVerified:true}' >> "$CB_H2_REPORT"
}

cb_h2_finish() { # <lane>
	if ! jq -es 'any(.[]; .h2 == "PASS") and any(.[]; .ac6 == "PASS")' "$CB_H2_REPORT" >/dev/null; then
		jq -nc '{status:"NOT_RUN",reason:"missing H2 or same-Pod address reuse evidence"}' >> "$CB_H2_REPORT"
		fail "T17 $1: missing H2 or AC6 evidence; see $CB_H2_REPORT"
	fi
	jq -nc '{status:"PASS",h2:"PASS",ac6:"PASS"}' >> "$CB_H2_REPORT"
	pass "T17 $1: H2 wire evidence and same-Pod address reuse recorded in $CB_H2_REPORT"
}
