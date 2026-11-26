#!/usr/bin/env bash
# Sourced only by the disposable guest driver; production launchers are unchanged.

matrix_guest() {
  [[ -f /var/lib/nosh-qemu-ready || -f /etc/nosh-profile-matrix/disposable ]] \
    || blocked 'matrix requires a disposable test host'
  sudo -n install -d -m 0755 /etc/nosh-profile-matrix
  sudo -n touch /etc/nosh-profile-matrix/disposable
  # Use the same signed Ubuntu snapshot already selected by the guest manifest.
  if [[ -f /etc/apt/nosh-qemu.list ]]; then
    sudo -n apt-get -o Dir::Etc::sourcelist=/etc/apt/nosh-qemu.list -o Dir::Etc::sourceparts=- update
    sudo -n apt-get -o Dir::Etc::sourcelist=/etc/apt/nosh-qemu.list -o Dir::Etc::sourceparts=- \
      install -y --no-install-recommends iptables ipset conntrack dnsmasq-base
  fi
  dpkg-query -W >"$OUT/matrix-packages.txt"
  python3 -B "$HARNESS/profile-matrix/worker.py" "$REPO" "$RESULTS"
}

matrix_select_case() {
  [[ -f /etc/nosh-profile-matrix/disposable ]] || blocked 'not a disposable matrix environment'
  [[ ${NOSH_MATRIX_CASE_ID:-} =~ ^r[0-9]+-(base|zig|durdraw|zig-durdraw)-(ordinary|net-learn)$ ]] || fail 'invalid matrix case'
  [[ ${NOSH_MATRIX_IMAGE:-} =~ ^sha256:[a-f0-9]{64}$ ]] || fail 'matrix requires an immutable image ID'
  case ${NOSH_MATRIX_TOOL_MODE:-} in unapplied|read-only|implementation) ;; *) fail 'invalid matrix tool mode' ;; esac
  STATE="$STATE/matrix/$NOSH_MATRIX_CASE_ID/$NOSH_MATRIX_TOOL_MODE"
  OUT="$OUT/matrix/$NOSH_MATRIX_CASE_ID/$NOSH_MATRIX_TOOL_MODE"
  WORK="$STATE/workspace"
  IMAGE_ID=$NOSH_MATRIX_IMAGE
  IMAGE=$IMAGE_ID
  mkdir -p "$STATE" "$OUT" "$WORK"
  MATRIX_TOOL_OPTIONS=(--agents none)
  if [[ $NOSH_MATRIX_TOOL_MODE != unapplied ]]; then
    MATRIX_TOOL_OPTIONS+=(--tool-mode "$NOSH_MATRIX_TOOL_MODE")
  fi
}

matrix_record_probe() {
  jq -nc --arg endpoint "$1" --arg expected "$2" --argjson exitCode "$3" \
    --argjson before "$4" --argjson after "$5" \
    '{endpoint:$endpoint,expected:$expected,exitCode:$exitCode,before:$before,after:$after}' >>"$OUT/probes.ndjson"
}

matrix_probe_tools() {
  docker exec -i "$1" python3 - "$WORK" "$NOSH_MATRIX_TOOL_MODE" "${NOSH_MATRIX_CAPABILITIES:-}" \
    <"$HARNESS/profile-matrix/tool-probe.py" >>"$OUT/tool-probes.ndjson"
  if [[ $NOSH_MATRIX_TOOL_MODE != unapplied ]]; then
    guard tools status --workdir "$WORK" --container "$1" >"$OUT/tool-container-status.json"
  fi
}

matrix_prepare_tools() {
  mkdir -p "$WORK/.codex" "$WORK/.agents/skills" "$STATE/history/sessions"
  printf '# protected fixture\n' >"$WORK/.codex/config.toml"
  printf 'Synthetic test instructions.\n' >"$WORK/AGENTS.md"
  printf 'Protected skill fixture.\n' >"$WORK/.agents/skills/protected.txt"
  python3 - "$STATE/history/sessions/fixture.jsonl" "$WORK" <<'PY'
import json, pathlib, sys
file, work = sys.argv[1:]
events = [{'type': 'session_meta', 'payload': {'id': 'matrix', 'cwd': work}}]
for index, command in enumerate(['pwd', 'touch ' + work + '/HISTORY_MUST_NOT_EXECUTE']):
    events.append({'type': 'response_item', 'payload': {'type': 'function_call', 'call_id': str(index),
        'name': 'exec_command', 'arguments': json.dumps({'cmd': command, 'workdir': work})}})
pathlib.Path(file).write_text(''.join(json.dumps(e) + '\n' for e in events))
PY
  [[ $NOSH_MATRIX_TOOL_MODE != unapplied ]] || return 0
  bash "$REPO/scripts/nosh.sh" tools init --scope directory --codex-home "$STATE/history" \
    --output-dir "$STATE/tool-report" --workdir "$WORK" --request-details none --no-prompt
  [[ ! -e $WORK/HISTORY_MUST_NOT_EXECUTE ]] || fail 'tool history was executed'
  docker run --rm --pull never --network none --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --tmpfs /tmp \
    --mount "type=bind,src=$HARNESS,dst=/harness,readonly" \
    --mount "type=bind,src=$REPO/policy-review,dst=/app/policy-review,readonly" \
    --mount "type=bind,src=$STATE,dst=$STATE" \
    --entrypoint /usr/local/bin/node "$IMAGE_ID" /harness/profile-matrix/tool-review.mjs \
    "$STATE/tool-report" "$WORK" "$NOSH_MATRIX_TOOL_MODE" >"$OUT/tool-review.json"
  local digest
  digest=$(jq -er '.policyDigest' "$OUT/tool-review.json")
  guard tools check --review "$STATE/tool-report" --workdir "$WORK" --policy-digest "$digest" >"$OUT/tool-check.json"
  # Reject changed bytes/digests before applying the actual reviewed proposal.
  if guard tools check --review "$STATE/tool-report" --workdir "$WORK" \
    --policy-digest "sha256:$(printf '%064d' 0)" >"$OUT/tool-wrong-digest.log" 2>&1; then
    fail 'tool check accepted a mismatched policy digest'
  fi
  guard tools apply --review "$STATE/tool-report" --workdir "$WORK" --policy-digest "$digest" --yes >"$OUT/tool-apply.json"
  if [[ $NOSH_MATRIX_TOOL_MODE == read-only ]]; then
    if printf '{}\n' | guard tools spec --workdir "$WORK" --tool-mode implementation >"$OUT/tool-unapproved-mode.log" 2>&1; then
      fail 'unapproved implementation mode was accepted'
    fi
    grep -q 'Requested mode is not approved' "$OUT/tool-unapproved-mode.log" || fail 'mode rejection had an unrelated cause'
  fi
  cp -a "$STATE/tool-report" "$OUT/tool-report"
}

matrix_cleanup() {
  local ok=true runs id containers
  # This driver is in a disposable host, but still removes only its exact image/workspace runs.
  if runs=$(guard runs); then
    while IFS= read -r id; do
      [[ -n $id ]] || continue
      run_action stop "$id" >/dev/null 2>&1 || true
      run_action rm "$id" >/dev/null 2>&1 || ok=false
    done < <(jq -r --arg work "$WORK" '.runs[] | select(.workdir == $work or .workspaceIdentity.canonicalPath == $work) | .runId' <<<"$runs")
  else
    ok=false
  fi
  [[ -z ${MATRIX_PLAIN_CONTAINER:-} ]] || docker rm -f "$MATRIX_PLAIN_CONTAINER" >/dev/null 2>&1 || ok=false
  if [[ -n ${NOSH_MATRIX_CASE_ID:-} ]]; then
    if containers=$(docker ps -aq --filter "label=io.notty.profile-matrix.case=$NOSH_MATRIX_CASE_ID-$NOSH_MATRIX_TOOL_MODE"); then
      while IFS= read -r id; do
        [[ -z $id ]] || docker rm -f "$id" >/dev/null 2>&1 || ok=false
      done <<<"$containers"
      if containers=$(docker ps -aq --filter "label=io.notty.profile-matrix.case=$NOSH_MATRIX_CASE_ID-$NOSH_MATRIX_TOOL_MODE"); then
        [[ -z $containers ]] || ok=false
      else
        ok=false
      fi
    else
      ok=false
    fi
  fi
  if [[ $INTERFACE_OWNED == true ]] && sudo -n ip link show nqemu-fixture >/dev/null 2>&1; then ok=false; fi
  if runs=$(guard runs); then
    [[ $(jq --arg work "$WORK" '[.runs[] | select(.workdir == $work or .workspaceIdentity.canonicalPath == $work)] | length' <<<"$runs") == 0 ]] || ok=false
  else
    ok=false
  fi
  [[ ! -e $WORK/HISTORY_MUST_NOT_EXECUTE ]] || ok=false
  if [[ -n ${NOSH_MATRIX_CASE_ID:-} ]]; then
    jq -n --argjson complete "$ok" '{complete:$complete}' >"$OUT/cleanup.json"
  fi
  [[ $ok == true ]]
}

matrix_case() {
  matrix_select_case
  prerequisites
  matrix_prepare_tools
  fixture_start
  local -a mode=()
  [[ $NOSH_MATRIX_TOOL_MODE == unapplied ]] || mode=(--tool-mode "$NOSH_MATRIX_TOOL_MODE")
  # Installed adapter verifies the real mounts before it releases the ordinary runner.
  MATRIX_PLAIN_CONTAINER=$(guard tools launch --workdir "$WORK" "${mode[@]}" -- \
    run -d --name "nosh-matrix-$NOSH_MATRIX_CASE_ID-$NOSH_MATRIX_TOOL_MODE" \
    --label "io.notty.profile-matrix.case=$NOSH_MATRIX_CASE_ID-$NOSH_MATRIX_TOOL_MODE" \
    -v "$WORK:$WORK:rw" "$IMAGE_ID" /bin/sh -c 'while sleep 3600; do :; done')
  probe "$MATRIX_PLAIN_CONTAINER" "$APPROVED" allow
  probe "$MATRIX_PLAIN_CONTAINER" "$REJECTED" allow
  matrix_probe_tools "$MATRIX_PLAIN_CONTAINER"
  docker rm -f "$MATRIX_PLAIN_CONTAINER" >/dev/null
  MATRIX_PLAIN_CONTAINER=''
  learn learn-both true
  learn learn-approved false
  audit_guest
  activate_guest
  enforce_guest enforce
  cp "$STATE/fixture/counts.json" "$OUT/fixture-counts.json"
  [[ ! -e $WORK/HISTORY_MUST_NOT_EXECUTE ]] || fail 'tool history was executed'
  record matrix-case passed "$NOSH_MATRIX_CASE_ID/$NOSH_MATRIX_TOOL_MODE"
}

matrix_gateway() {
  matrix_select_case
  python3 -B "$HARNESS/profile-matrix/gateway.py" "$REPO" "$STATE" "$OUT" "$IMAGE_ID"
}
