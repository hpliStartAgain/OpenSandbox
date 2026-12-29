#!/usr/bin/env bash
# Reproduces https://github.com/opensandbox-group/OpenSandbox/issues/4138 on a
# live stack from `integration-env.sh up`: resume a Fast Sandbox while its
# pause has already sealed Vault and Policy, then check that both are usable.
#
# Usage: race.sh <control|fixed> <OpenSandbox checkout> <output directory>
ARM="$1" OSB="$2" OUT="$3"
# shellcheck source=/dev/null
source "$OSB/scripts/fast-sandbox-env/verify/vault.sh"
set +eE +o pipefail # grep -q closes pipes early
trap - ERR
mkdir -p "$OUT"
RESULTS="$OUT/rounds.jsonl"; : > "$RESULTS"
EGRESS_LOG="$OUT/egress-live.log"
resolve_osb; require_template_id; load_mitm_echo_endpoint

say() { printf '[race %s] %s\n' "$(date -u +%T.%3N)" "$*" | tee -a "$OUT/race.log"; }
ms() { echo $(($(date +%s%N) / 1000000)); }
poll() { # seconds interval command...
	local end=$(($(ms) + $1 * 1000)) every="$2"; shift 2
	until "$@" >/dev/null 2>&1; do (($(ms) < end)) || return 1; sleep "$every"; done
}
call() { # method path [body] -> CODE, BODY
	local out
	out="$(curl -sS -m 60 -X "$1" -H "OPEN-SANDBOX-API-KEY: $SERVER_API_KEY" -H 'Content-Type: application/json' \
		${3:+-d "$3"} -w '\n%{http_code}' "$SERVER_URL$2" 2>&1)"
	CODE="${out##*$'\n'}" BODY="${out%$'\n'*}"
}
is200() { call GET "$1"; [[ "$CODE" == 200 ]]; }
runtime_state() { kubectl_get "sandbox/$VERIFY_ID" '{.status.runtime.state}' 2>/dev/null; }
settled() { [[ "$(runtime_state)" == Ready ]] && sandbox_running; }
round_log() { tail -n "+$((OFFSET + 1))" "$EGRESS_LOG" | grep -F "$SUBJECT"; }
seen() { round_log | grep -qE "$1"; }
injected() { mitm_ca_guest_header_is x-api-key "$1"; }
allows() { is200 "/sandboxes/$VERIFY_ID/networkpolicy" && jq -e --arg t "$1" '[.policy.egress[]?.target]|index($t)!=null' <<<"$BODY" >/dev/null; }
check() { # name command... -> appends to FAILED
	local name="$1"; shift
	if "$@"; then say "    ok   $name"; else say "    FAIL $name (last HTTP $CODE: ${BODY:0:160})"; FAILED+=("$name"); fi
}

POD="$(first_pool_pod)"
[[ -n "$POD" ]] || { say "no pool pod"; exit 2; }
kubectl -n "$RESOURCE_NS" logs -f "$POD" -c egress --tail=0 > "$EGRESS_LOG" 2>&1 &
FOLLOW=$!
trap 'kill "$FOLLOW" 2>/dev/null' EXIT

policy="$OUT/policy.json"
jq -n --arg ip "$MITM_ECHO_IP" --arg d "$MITM_ECHO_DOMAIN" \
	'{defaultAction:"deny",egress:[{action:"allow",target:$ip},{action:"allow",target:$d}]}' > "$policy"

round() { # trigger: seal | delay in seconds
	local trigger="$1" v1 v2 rev pol t0 pause_code resume_code before class vault_ms=-1 policy_ms=-1 vcode pcode start running_ms=-1
	FAILED=()
	N=$((N + 1)); v1="v1-$N-$RANDOM" v2="v2-$N-$RANDOM"
	VERIFY_ID="$(osb_api sandbox create --template "$TEMPLATE_ID" --timeout 1h --network-policy-file "$policy" \
		--skip-health-check -o json 2>>"$OUT/osb.err" | jq -r '.id // empty')"
	[[ -n "$VERIFY_ID" ]] || { say "round $N: create failed"; SETUP_FAILED=1; return; }
	poll 180 1 settled || { say "round $N: not Running"; SETUP_FAILED=1; return; }
	SUBJECT="s-$(kubectl_get "sandbox/$VERIFY_ID" '{.metadata.uid}')"; OFFSET=0
	poll 60 1 seen "data-plane-ready, policy active" || { say "round $N: not registered"; SETUP_FAILED=1; return; }
	call POST "/sandboxes/$VERIFY_ID/credential-vault" "$(jq -n --arg v "$v1" --arg d "$MITM_ECHO_DOMAIN" \
		'{credentials:[{name:"tok",source:{type:"inline",value:$v}}],bindings:[{name:"echo",match:{hosts:[$d]},auth:{type:"apiKey",name:"X-Api-Key",credential:"tok"}}]}')"
	rev="$(jq -r '.revision // empty' <<<"$BODY")"
	poll 90 1 injected "$v1" || { say "round $N: no injection before the pause (POST $CODE)"; SETUP_FAILED=1; return; }
	is200 "/sandboxes/$VERIFY_ID/networkpolicy"; pol="$(jq -cS .policy <<<"$BODY")"
	say "round $N ($trigger) $VERIFY_ID: ready, vault revision $rev"

	OFFSET="$(wc -l < "$EGRESS_LOG")"
	t0="$(ms)"
	# In the background: the resume must not wait for the pause response.
	{ call POST "/sandboxes/$VERIFY_ID/pause"; echo "$CODE" > "$OUT/pause.code"; } &
	local pause_pid=$!
	if [[ "$trigger" == seal ]]; then
		poll 30 0.02 seen "vault exported to snapshot bundle, subject sealed" || say "    no seal within 30 s"
	else
		sleep "$trigger"
	fi
	before="$(runtime_state)"; start="$(ms)"
	call POST "/sandboxes/$VERIFY_ID/resume"; resume_code="$CODE"
	wait "$pause_pid"; pause_code="$(cat "$OUT/pause.code")"
	say "    pause $pause_code; resume $resume_code after $((start - t0)) ms, runtime state was $before"
	poll 240 0.5 settled && running_ms=$(($(ms) - start))
	sleep 2 # let the last egress log lines arrive
	# Removal or an imported bundle means that the checkpoint was restored.
	if seen "REMOVE_BINDING complete|landed for the next registration|imported from"; then class=restored
	elif seen "vault exported to snapshot bundle, subject sealed"; then class=superseded-after-seal
	else class=superseded-before-seal; fi
	poll 60 0.5 is200 "/sandboxes/$VERIFY_ID/credential-vault" && vault_ms=$(($(ms) - start)); vcode="$CODE"
	poll 5 0.5 is200 "/sandboxes/$VERIFY_ID/networkpolicy" && policy_ms=$(($(ms) - start)); pcode="$CODE"
	say "    $class; Running ${running_ms} ms, vault $vcode ${vault_ms} ms, policy $pcode ${policy_ms} ms after resume"
	kubectl -n "$RESOURCE_NS" get sandbox "$VERIFY_ID" -o json | jq '.status' > "$OUT/round-$N-status.json"

	if [[ "$vcode" == 200 && "$pcode" == 200 ]]; then
		check "policy unchanged" test "$(jq -cS .policy <<<"$BODY")" == "$pol"
		check "vault revision unchanged" vault_revision_is "$rev"
		check "credential injected after the race" poll 60 1 injected "$v1"
		call PATCH "/sandboxes/$VERIFY_ID/credential-vault" "$(jq -n --arg v "$v2" '{credentials:{replace:[{name:"tok",source:{type:"inline",value:$v}}]}}')"
		check "vault update accepted" test "$CODE" == 200
		check "updated credential injected" poll 60 1 injected "$v2"
		call PATCH "/sandboxes/$VERIFY_ID/networkpolicy" '[{"action":"allow","target":"github.com"}]'
		check "policy update accepted" test "$CODE" == 200
		check "policy update visible" poll 30 1 allows github.com
		# The canceled checkpoint must not get in the way of the next one.
		OFFSET="$(wc -l < "$EGRESS_LOG")"
		call POST "/sandboxes/$VERIFY_ID/pause"
		check "next pause completes" poll 240 1 sandbox_paused
		call POST "/sandboxes/$VERIFY_ID/resume"
		check "next resume completes" poll 240 1 settled
		check "updated credential survives a full pause" poll 90 1 injected "$v2"
		check "updated policy survives a full pause" poll 30 1 allows github.com
	else
		FAILED+=("vault $vcode" "policy $pcode")
	fi
	jq -nc --argjson n "$N" --arg trigger "$trigger" --arg class "$class" --arg state "$before" --arg vault "$vcode" --arg policy "$pcode" \
		--argjson delay "$((start - t0))" --argjson running "$running_ms" --argjson vault_ms "$vault_ms" --argjson policy_ms "$policy_ms" \
		'{round:$n,trigger:$trigger,resume_delay_ms:$delay,state_at_resume:$state,outcome:$class,running_ms:$running,vault:$vault,vault_ms:$vault_ms,policy:$policy,policy_ms:$policy_ms,failed:$ARGS.positional}' \
		--args "${FAILED[@]}" >> "$RESULTS"
	osb_api sandbox kill "$VERIFY_ID" >/dev/null 2>&1
	poll 60 1 verify_sandbox_gone || say "    sandbox still present after kill"
}

N=0 SETUP_FAILED=0 CODE="" BODY=""
for trigger in ${TRIGGERS:-seal 1 seal 0.5 seal 1}; do round "$trigger"; done

raced="$(jq -s '[.[]|select(.outcome=="superseded-after-seal")]|length' "$RESULTS")"
bad="$(jq -s '[.[]|select(.outcome=="superseded-after-seal" and (.failed|length)>0)]|length' "$RESULTS")"
other_bad="$(jq -s '[.[]|select(.outcome!="superseded-after-seal" and (.failed|length)>0)]|length' "$RESULTS")"
rc=1
if ((SETUP_FAILED)); then verdict="INVALID: a round could not be set up"
elif ((raced < 2)); then verdict="INVALID: only $raced round(s) hit the race"
elif [[ "$ARM" == control ]] && ((bad == raced && other_bad == 0)); then verdict="REPRODUCED: $bad of $raced raced rounds lost Vault or Policy"; rc=0
elif [[ "$ARM" == control ]]; then verdict="NOT REPRODUCED consistently: $bad of $raced raced rounds failed, $other_bad other failures"
elif ((bad == 0 && other_bad == 0)); then verdict="FIXED: all $raced raced rounds kept Vault and Policy usable"; rc=0
else verdict="BROKEN: $bad of $raced raced rounds failed, $other_bad other failures"; fi
say "$ARM: $verdict"
{
	echo "### $ARM: $verdict"
	echo "| Round | Trigger | Resume after (ms) | State at resume | Outcome | Running (ms) | Vault | Policy | Failed checks |"
	echo "|---|---|---|---|---|---|---|---|---|"
	jq -r '"| \(.round) | \(.trigger) | \(.resume_delay_ms) | \(.state_at_resume) | \(.outcome) | \(.running_ms) | \(.vault) | \(.policy) | \(.failed|join("; ")) |"' "$RESULTS"
} | tee "$OUT/summary.md"
exit "$rc"
