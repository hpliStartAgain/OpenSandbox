# Copyright 2026 The OpenSandbox Authors
# SPDX-License-Identifier: Apache-2.0

# Only this checkout-local image name opts the runner into the private build.
cb_h2_fixture() {
	[[ "${IMG_EGRESS:-}" == localhost/opensandbox/egress:t17-h2-acceptance ]]
}

cb_h2_build_image() (
	set -o pipefail
	local context revision dockerfile_sha
	revision="$(git -C "$OSB_ROOT" rev-parse --verify HEAD)" || return 1
	context="$(mktemp -d)" || return 1
	trap 'rm -rf "$context"' EXIT
	# Use committed egress and shared Go sources. The runner may patch the
	# Dockerfile for its build network, so preserve and identify those bytes.
	git -C "$OSB_ROOT" archive "$revision" components/egress components/internal | tar -x -C "$context" || return 1
	cp "$OSB_ROOT/components/egress/Dockerfile" "$context/components/egress/Dockerfile" || return 1
	dockerfile_sha="$(openssl dgst -sha256 "$context/components/egress/Dockerfile" | awk '{print $NF}')" || return 1
	[[ "$dockerfile_sha" =~ ^[a-f0-9]{64}$ ]] || return 1
	# shellcheck disable=SC2086
	docker build ${DOCKER_BUILD_FLAGS:-} --quiet --build-arg GOPROXY="${GOPROXY:-}" \
		--build-arg GOFLAGS=-tags=osep0023h2acceptance --build-arg "GIT_COMMIT=$revision" \
		--build-arg "LDFLAGS=-X main.h2FixtureDockerfileSHA256=$dockerfile_sha" \
		--label "org.opencontainers.image.revision=$revision" \
		--label "io.opensandbox.t17.dockerfile-sha256=$dockerfile_sha" \
		-f "$context/components/egress/Dockerfile" -t "$IMG_EGRESS" "$context" >/dev/null
)

# Only a currently listening Unix socket can select a receipt. Receipts left
# behind by a killed launcher, or ambiguity during a replacement, cannot pass.
cb_h2_confirmed_receipt() { # <Fastlet Pod>
	local selector='$4 == "00010000" && $5 == "0001" && $6 == "01" &&
		$8 ~ /^\/run\/opensandbox\/egress-revisions\/subject-[A-Za-z0-9_-]+\/receiver\.sock$/ {print $8}'
	kubectl -n "$RESOURCE_NS" exec "$1" -c egress -- sh -ec '
		set -f
		set -- $(awk "$1" /proc/net/unix)
		[ "$#" -eq 1 ] || exit 1
		digest="$(printf %s "$1" | sha256sum)"
		printf "\"%s\"\n" "${digest%% *}"
		cat "${1%/*}.h2-acceptance.json"
	' sh "$selector" 2>/dev/null | jq -cse 'select(length == 2) | .[0] as $socket |
		.[1] | select(($socket | test("^[0-9a-f]{64}$")) and .socketPathSHA256 == $socket
		and .capability == "bound-h2-v1" and .subjectStreams == 2 and .processStreams == 3
		and (.controlGenerationSHA256 | test("^[0-9a-f]{64}$")) and (.imageSourceRevision | test("^[0-9a-f]{40}$"))
		and (.imageDockerfileSHA256 | test("^[0-9a-f]{64}$"))) |
		{capability,subjectStreams,processStreams,controlGenerationSHA256,socketPathSHA256,imageSourceRevision,imageDockerfileSHA256}'
}

cb_h2_report_begin() { # <native|overlaybd> <template id>
	local dir runner_revision harness_changes
	runner_revision="$(git -C "$OSB_ROOT" rev-parse HEAD)" || fail "T17: cannot identify runner checkout"
	harness_changes="$(git -C "$OSB_ROOT" status --porcelain -- scripts/fast-sandbox-env)" || fail "T17: cannot inspect runner harness"
	dir="$(mktemp -d "$WORK/t17-$1.XXXXXX")"
	CB_H2_REPORT="$dir/evidence.jsonl"
	jq -nc --arg lane "$1" --arg template "$2" --arg image "$IMG_EGRESS" --arg runner "$runner_revision" \
		--arg dirty "$harness_changes" '{status:"NOT_RUN",lane:$lane,templateId:$template,egressImage:$image,
		  runnerCheckoutRevision:$runner,runnerHarnessModified:($dirty != "")}' > "$CB_H2_REPORT"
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
	local pod node ready_nodes image_id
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

	CB_H2_CONFIRMED="$(cb_h2_confirmed_receipt "$5")" || fail "T17: cannot identify a single live, confirmed H2 receiver"
	CB_H2_POD="$5"
	cb_h2_upload_clients "$1" "$2"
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
	local notice current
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
	current="$(cb_h2_confirmed_receipt "$CB_H2_POD")" || fail "T17: cannot recheck the confirmed H2 receiver"
	[[ "$current" == "$CB_H2_CONFIRMED" ]] || fail "T17: confirmed H2 receiver changed during the wire probe"
	jq -nc --argjson a "$CB_H2_A_FIRST" --argjson b "$CB_H2_B_FIRST" --argjson notice "$notice" \
		--argjson next "$CB_RESULT" --argjson rev "$5" --argjson receipt "$current" \
		'{h2:"PASS",confirmedReceiver:$receipt,aFirst:$a.last.stream_id,bFirst:$b.last.stream_id,removedBindingRevision:$rev,
		  aGoAway:$notice.goaway,bNext:$next.last.stream_id,originProtocol:$next.last.origin.proto,
		  distinctOriginCredentialsVerified:true,sameSocketsVerified:true}' >> "$CB_H2_REPORT"
}

cb_h2_finish() { # <lane>
	if ! jq -es 'any(.[]; .guestZipapp.runnerSHA256 != null) and any(.[]; .h2 == "PASS" and .confirmedReceiver != null)
		and any(.[]; .ac6 == "PASS" and .observedLeafSHA256 != null)' "$CB_H2_REPORT" >/dev/null; then
		jq -nc '{status:"NOT_RUN",reason:"missing bundle, H2 receipt or same-Pod address reuse evidence"}' >> "$CB_H2_REPORT"
		fail "T17 $1: missing bundle, H2 receipt or AC6 evidence; see $CB_H2_REPORT"
	fi
	jq -nc '{status:"PASS",h2:"PASS",ac6:"PASS"}' >> "$CB_H2_REPORT"
	pass "T17 $1: H2 wire evidence and same-Pod address reuse recorded in $CB_H2_REPORT"
}
