#!/usr/bin/env bash
set -euo pipefail

resolve_script_dir() {
  local source="${BASH_SOURCE[0]}"
  local dir

  while [[ -L "$source" ]]; do
    dir="$(cd -P "$(dirname "$source")" && pwd)"
    source="$(readlink "$source")"
    if [[ "$source" != /* ]]; then
      source="$dir/$source"
    fi
  done

  cd -P "$(dirname "$source")" && pwd
}

SCRIPT_DIR="$(resolve_script_dir)"
REPO_ROOT="$(cd -P "$SCRIPT_DIR/.." && pwd)"
report_launch_failure() {
  if command -v python3 >/dev/null 2>&1 && [[ -f "$REPO_ROOT/scripts/nosh-diagnostic.py" ]]; then
    if python3 -I -S "$REPO_ROOT/scripts/nosh-diagnostic.py" "$*"; then
      return 0
    fi
  fi
  # Keep early launcher errors useful even when Python itself is unavailable.
  printf 'Stopped: launch\n  Found: %s\n' "$*" >&2
  printf '%s\n' \
    '  Why: The selected launch cannot pass this check. Further cause has not been established.' \
    '  Next: Resolve the condition above. Run nosh status --no-prompt in this workspace to inspect configuration, or nosh --help to check command options.' \
    '  Expected: The reported condition is resolved; retry the same command to continue its checks.' >&2
}
if [[ -t 0 && -t 1 && "${NOSH_TERMINAL_GUARD_PID:-}" != "$PPID" ]]; then
  exec python3 -I -S "$SCRIPT_DIR/nosh-terminal-session.py" bash "$SCRIPT_DIR/nosh.sh" "$@"
fi
if [[ -f "$SCRIPT_DIR/nosh-source.sh" ]]; then
  source "$SCRIPT_DIR/nosh-source.sh"
  nosh_select_source "$REPO_ROOT" "$@"
  if [[ "$NOSH_HOME" != "$REPO_ROOT" ]]; then
    exec bash "$NOSH_HOME/scripts/nosh.sh" "$@"
  fi
fi
if [[ "${1:-}" == cache ]]; then
  shift
  exec python3 -I -S "$SCRIPT_DIR/nosh-cache.py" "$@"
fi
BACKEND=""
while [[ "${1:-}" == --docker || "${1:-}" == --qemu || "${1:-}" == --bwrap ]]; do
  if [[ -n "$BACKEND" && "$BACKEND" != "${1#--}" ]]; then
    report_launch_failure 'conflicting backend selectors; choose one of --docker, --qemu, or --bwrap.'
    exit 2
  fi
  BACKEND="${1#--}"
  shift
done
if [[ "${1:-}" == sync ]]; then
  if [[ -n "$BACKEND" ]]; then
    report_launch_failure 'sync transfers host Codex sessions over SSH; omit the runtime backend selector.'
    exit 2
  fi
  shift
  exec bash "$SCRIPT_DIR/sync-codex-sessions.sh" "$@"
fi
if [[ "${1:-}" == image ]]; then
  if [[ -n "$BACKEND" ]]; then
    report_launch_failure 'image builds select their backend in BUILD setup; omit the runtime backend selector.'
    exit 2
  fi
  shift
  exec python3 -I -S "$SCRIPT_DIR/nosh-image.py" "$@"
fi
if [[ "${1:-}" == reinstall ]]; then
  if [[ -n "$BACKEND" ]]; then
    report_launch_failure 'reinstall manages the host installation and selected workspace; omit the runtime backend selector.'
    exit 2
  fi
  shift
  exec python3 -I -S "$SCRIPT_DIR/nosh-reinstall.py" "$@"
fi
if [[ "${1:-}" == refresh ]]; then
  if [[ -n "$BACKEND" ]]; then
    report_launch_failure 'refresh manages the host installation and selected workspace; omit the runtime backend selector.'
    exit 2
  fi
  shift
  if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then
    exec python3 -I -S "$SCRIPT_DIR/nosh-refresh.py" "$@"
  fi
  if [[ "${1:-}" == installation ]]; then
    shift
    exec python3 -I -S "$SCRIPT_DIR/nosh-refresh.py" "$@"
  fi
  report_launch_failure 'Codex uses the live host profile. Use nosh refresh installation for reinstall workflows.'
  exit 2
fi
if [[ -z "$BACKEND" && "${1:-}" == audit ]]; then
  audit_workdir="$PWD"
  audit_arguments=("$@")
  for ((audit_index = 1; audit_index < ${#audit_arguments[@]}; audit_index++)); do
    case "${audit_arguments[$audit_index]}" in
      --workdir)
        if ((audit_index + 1 >= ${#audit_arguments[@]})); then
          report_launch_failure '--workdir requires a value; supply the workspace directory after --workdir.'
          exit 2
        fi
        audit_index=$((audit_index + 1))
        audit_workdir="${audit_arguments[$audit_index]}"
        ;;
      --workdir=*)
        audit_workdir="${audit_arguments[$audit_index]#--workdir=}"
        ;;
    esac
  done
  audit_project="$audit_workdir/.nosh/project.json"
  if [[ -e "$audit_project" || -L "$audit_project" ]]; then
    audit_backend="$(python3 -I -S -c '
import json, sys
sys.path.insert(0, sys.argv[2] + "/lib")
from nosh.schema_changes import mismatch
with open(sys.argv[1], encoding="utf-8") as stream:
    document = json.load(stream)
version = document.get("schemaVersion") if isinstance(document, dict) else None
if type(version) is not int or version != 1:
    raise SystemExit(str(mismatch("NoshProject", version, 1, path=sys.argv[1])))
environments = document.get("environments") if isinstance(document, dict) else None
if (not isinstance(document, dict) or document.get("kind") != "NoshProject"
        or document.get("schemaVersion") != 1
        or not isinstance(environments, list) or not environments
        or any(item not in ("docker", "qemu") for item in environments)
        or len(set(environments)) != len(environments)):
    raise SystemExit("invalid .nosh/project.json execution environments")
print("qemu" if environments == ["qemu"] else "docker")
' "$audit_project" "$REPO_ROOT")" || exit 2
    if [[ "$audit_backend" == qemu ]]; then
      BACKEND=qemu
    fi
  fi
fi
case "${BACKEND:-docker}" in
  qemu)
    exec bash "$SCRIPT_DIR/nosh-qemu.sh" "$@"
    ;;
  bwrap)
    report_launch_failure '--bwrap is not implemented; select --docker or a configured --qemu backend.'
    exit 2
    ;;
esac
LAUNCH_ARGUMENTS=("$@")
# The default entrypoint uses the same saved DEV workload as Setup's Start.
# Explicit legacy options retain their own parser; setup actions never fall back
# to that parser when validation, binding, or a managed launch fails.
setup_start_arguments=("$@")
if [[ "${setup_start_arguments[0]:-}" == start || "${setup_start_arguments[0]:-}" == attach ]]; then
  setup_start_arguments=("${setup_start_arguments[@]:1}")
fi
setup_start_workdir="$PWD"
setup_start_selected=true
setup_session_options=()
if [[ "${LAUNCH_ARGUMENTS[0]:-}" == attach ]]; then
  setup_session_options+=(--attach-only)
fi
for ((setup_index = 0; setup_index < ${#setup_start_arguments[@]}; setup_index++)); do
  case "${setup_start_arguments[$setup_index]}" in
    --shell) setup_session_options+=(--shell) ;;
    --http-inspection|--inspection-failure-mode)
      setup_option="${setup_start_arguments[$setup_index]}"
      setup_index=$((setup_index + 1))
      if ((setup_index >= ${#setup_start_arguments[@]})); then
        report_launch_failure "$setup_option requires a value"
        exit 2
      fi
      setup_session_options+=("$setup_option" "${setup_start_arguments[$setup_index]}")
      ;;
    --http-inspection=*|--inspection-failure-mode=*) setup_session_options+=("${setup_start_arguments[$setup_index]}") ;;
    --workdir)
      setup_index=$((setup_index + 1))
      if ((setup_index >= ${#setup_start_arguments[@]})); then
        report_launch_failure '--workdir requires a value; supply the workspace directory after --workdir.'
        exit 2
      fi
      setup_start_workdir="${setup_start_arguments[$setup_index]}"
      ;;
    --workdir=*) setup_start_workdir="${setup_start_arguments[$setup_index]#--workdir=}" ;;
    *) setup_start_selected=false; break ;;
  esac
done
if [[ "$setup_start_selected" == true && ( -e "$setup_start_workdir/.nosh/setup.json" || -L "$setup_start_workdir/.nosh/setup.json" ) ]]; then
  selected_image=$(python3 -I -S -c 'import sys; sys.path.insert(0, sys.argv[1]+"/lib"); from nosh.setup import model, defaults; d=model.load_document(sys.argv[2], create=False); print(defaults.image_selection(d["workloads"]["dev"], d.get("imageGraph"))["reference"])' "$REPO_ROOT" "$setup_start_workdir") || exit 2
  if [[ -n "$selected_image" || "${LAUNCH_ARGUMENTS[0]:-}" == attach ]]; then
    exec python3 -I -S "$REPO_ROOT/scripts/nosh-setup.py" start dev --workdir "$setup_start_workdir" "${setup_session_options[@]}"
  fi
fi
if [[ "$setup_start_selected" == true && "${LAUNCH_ARGUMENTS[0]:-}" != attach ]]; then
  global_image=$(python3 -I -S -c 'import sys; sys.path.insert(0, sys.argv[1]+"/lib"); from nosh.setup.defaults import load; print(load().get("devImage", ""))' "$REPO_ROOT") || exit 2
  if [[ -n "$global_image" ]]; then
    exec python3 -I -S "$REPO_ROOT/scripts/nosh-setup.py" start dev --workdir "$setup_start_workdir" "${setup_session_options[@]}"
  fi
  if [[ -t 0 && -t 1 ]]; then
    exec python3 -I -S "$REPO_ROOT/scripts/nosh-setup.py" --workdir "$setup_start_workdir"
  fi
  printf 'No DEV image selected. Run: nosh setup --workdir %q\n' "$setup_start_workdir" >&2
  exit 2
fi
if [[ "${1:-}" == setup ]]; then
  shift
  exec python3 -I -S "$REPO_ROOT/scripts/nosh-setup.py" "$@"
fi
if [[ "${1:-}" == install ]]; then
  shift
  exec python3 -I -S "$REPO_ROOT/scripts/nosh-install.py" "$@"
fi
if [[ "${1:-}" == status ]]; then
  shift
  exec python3 -I -S "$REPO_ROOT/scripts/nosh-status.py" "$@"
fi
if [[ "${1:-}" == detail ]]; then
  shift
  exec python3 -I -S "$REPO_ROOT/scripts/nosh-detail.py" "$@"
fi
if [[ "${1:-}" == auth && " $* " != *" --secure "* ]]; then
  shift
  exec python3 -I -S "$REPO_ROOT/scripts/nosh-pair.py" auth "$@"
fi
if [[ "${1:-}" == collab && "${2:-}" == bridge ]]; then
  shift 2
  exec python3 -I -S "$REPO_ROOT/scripts/nosh-pair.py" bridge "$@"
fi
if [[ "${1:-}" == config || "${1:-}" == init ]]; then
  report_launch_failure "$1 was removed; use nosh setup for configuration or nosh install for host installation."
  exit 2
fi
if [[ "${1:-}" == uninstall ]]; then
  shift
  exec bash "$REPO_ROOT/scripts/uninstall-nosh.sh" "$@"
fi
if [[ "${1:-}" == net && ( "${2:-}" == review || "${2:-}" == apply || "${2:-}" == inventory || "${2:-}" == prepare || "${2:-}" == check || "${2:-}" == tooling-status ) ]]; then
  shift
  exec bash "$REPO_ROOT/scripts/nosh-net-review.sh" "$@"
fi
if [[ "${1:-}" == tools ]]; then
  shift
  exec bash "$REPO_ROOT/scripts/nosh-tools.sh" "$@"
fi
ORIGINAL_CWD="$PWD"
DEFAULT_PORT="3000"
DEFAULT_OLLAMA_HOST="172.17.0.1:11434"
DEFAULT_MCP_SPAWN_OTP_TTL_SECONDS="3600"
BUILTIN_PROFILE_PATH="$REPO_ROOT/config/nosh-profiles.json"
NOSH_PATH_CONFIG_LOADED="false"
NOSH_PATH_CONFIG_PRESENT="false"
NOSH_PATH_CONFIG_BIN_DIR=""
NOSH_PATH_CONFIG_NOSH_BIN=""
NOSH_PATH_CONFIG_GUARD_BIN=""
NOSH_PATH_CONFIG_GUARD_PREFIX=""
NOSH_PATH_CONFIG_PRIVILEGED_BIN=""

usage() {
  cat <<'EOF'
Advanced options:
  --noauth                 Disable generated HTTP basic auth
  --no-oauth               Disable OAuth Bearer authentication
  --no-otp-auth            Use OTP-only auth (no Basic or OAuth; spawn OTP remains required)
  --no-otp                 Disable terminal spawn OTP enforcement
  --otp VALUE              Spawn OTP; generated by default for new containers
  --security-mode MODE     Container security: legacy (default), learn, audit, or enforce
  --security-profile-dir PATH
                          Candidate directory for audit or approved directory for enforce
  --service-profile-dir PATH
                          Companion service candidate for full-runtime audit
  --publish [HOST:]PORT    Publish container port 3000 (legacy mode only)
  -P [HOST:]PORT           Short form for --publish
  --network NETWORK        Docker network, e.g. none (legacy mode only)
  --tool-mode MODE         Applied environment: read-only (default) or implementation
  --allow-mcp-tool NAME    Restrict Notty MCP to NAME; repeat to allow more tools
  --codex-home PATH        Custom host Codex home
  --agent-skills ro|rw     External agent skills access (default ro)
  --agent-settings rw      Codex settings are shared read/write
  --agent-plugins rw       Codex plugins are shared read/write
  --agent-baseline FILE@sha256:DIGEST  Pinned dev baseline, net learn only
  --config PATH            Load an additional Notty config.json layer

Development options:
  --workload dev|run       Workload (default: dev)
  --agents auto|none|NAMES  Dev homes: codex,claude,gemini,antigravity (default: auto)
  -p, --profile NAMES      Comma-separated profiles, e.g. codex,durdraw,zig,arduino
  --profile-list           List available profiles and exit
  --collab                 Enable the Collab UI, APIs, and supervisor
  --resume                 Enable Collab and bundled service; run Codex resume
                           (bypass flag only when no tool environment policy is active)
  --shell                  Open Bash for this DEV session, ignoring default commands
  --no-collab              Disable Collab even when enabled elsewhere
  --start-app              Start bundled /app Notty service without prompting
  --no-start-app           Keep container alive without starting bundled /app service

Everyday options:
  --image IMAGE            Docker image (default: nosh)
  --name NAME              Override name (default: <workdir-basename>)
  --workdir PATH           Workdir to mount and enter (default: cwd)
  --persist                Keep container after the primary shell exits
  --detach                 Start without attaching a shell (implies --persist)
  --http-inspection MODE   Runtime inspector: none, mitmproxy or burp
  --inspection-failure-mode MODE  best-effort continues after loss; required stops
  --dry-run                Print Docker or guard commands instead of running them
  -h, --help               Show help

After nosh setup, nosh and nosh start launch the saved DEV image, command, mode,
and agent state. --workdir PATH selects another project. Setup's Start DEV button
uses the same workload. Use nosh setup start run for the RUN workload.
Set your personal DEV command in nosh setup > Personal defaults.
Project commands override it. --shell opens Bash for one session.
Unmanaged setup workloads open a new session in an existing matching container,
starting it if stopped. Existing containers retain their current configuration.

Without project setup, or with explicit legacy launch options, Start attaches
to an existing running project container first. For new legacy launches,
interactive start offers an existing policy, profiling a new run, or running
without policy, in that order. Each prompt defaults to Yes.
Guard verifies activation before use. --security-mode legacy skips these prompts.

Commands:
  sync       Pull or push Codex sessions over SSH after confirmation (default: pull)
  image      Build project OCI/Docker archives using rootless BuildKit or QEMU
  status     Check launcher setup and Guard readiness; show setup guidance
  detail     Show verified service identity, endpoints, and credential status (no secret values)
  install    Install Nosh Guard and user symlinks (developer host bootstrap)
  reinstall  Rebuild and reinstall with fresh Nosh state and workspace settings
             Removes all verified Nosh containers across projects; see reinstall --help
  refresh installation    Review installation cleanup and reinstall
  cache      Fetch, inspect, or prune tool bundles; select prefer-cache or cache-only
  completion Generate shell completion (currently: completion bash)
  set-login-password
             Set the container user's Unix password interactively for vlock
  auth reset Invalidate OAuth clients, grants, tokens, and spawn OTPs for this workspace
  auth otp   Mint a single-use spawn OTP for this workspace and show it once
  auth basic rotate
             Rotate the service HTTP password and show the new value once
  collab bridge
             Connect an external MCP client over the authenticated stdio bridge
  gateway    Issue short-lived signed deployment grants
  policy     Project accepted semantic-graph decisions into target policy
  review     Build, inspect, and serve semantic policy-review graphs
  build      Profile Docker builds and inspect build-profile state
  net        Learn, audit, approve, enforce, or inspect a workspace network profile
  audit      Inspect, follow, verify, or export the append-only project audit ledger
  tools      Initialize tool history; review, check, apply, inspect, or roll back policy
  uninstall  Remove verified user setup, then optionally remove Guard
  setup      Configure and run dev, build, and run workloads
  rm         Remove the project container
  recreate   Remove and start a fresh project container
  stop       Stop the project container
  attach     Attach to an existing project container
  start      Launch the saved DEV workload (default)

Examples and backends:
  Choose one backend; place it before the command and options.
  nosh --qemu             Start or attach using the persistent QEMU launcher
                         See nosh --qemu --help for its commands and options
  nosh --docker           Start or attach using Docker (default backend)
  nosh --bwrap            Not implemented yet
  nosh --detach           Start without attaching a shell
  nosh attach             Attach to an existing project container
  nosh                    Launch this project's saved DEV workload

Usage: nosh [--docker|--qemu|--bwrap] [command] [options]
EOF
}

auth_usage() {
  cat <<'EOF'
Usage: nosh.sh auth otp|reset [options]

`auth otp` mints one spawn OTP and prints its plaintext once. `auth reset`
invalidates OAuth clients, grants, tokens, and spawn OTPs for the current
workspace. Legacy auth state survives container recreation under
XDG_STATE_HOME; `--secure` selects the Guard daemon's separate state tree.

Options:
  --image IMAGE            Docker image containing the auth-state helper (default: nosh)
  --workdir PATH           Workspace whose auth state is managed (default: cwd)
  --secure                 Reset Guard daemon state instead of legacy XDG state (reset only)
  --dry-run                Print the Docker or Guard command without changing auth state
  -h, --help               Show help
EOF
}

build_usage() {
  cat <<'EOF'
Usage: nosh.sh build <command> [options]

Commands:
  profile    Capture performance and behavior evidence for a Docker build
  status     Show build-profile state for a context or a specific run
  net        Learn or inspect a Docker build's network requirements

Run `nosh.sh build <command> --help` for command-specific options.
EOF
}

build_profile_usage() {
  cat <<'EOF'
Usage: nosh.sh build profile [options] [context] [-- buildx-options...]

Options:
  --file PATH              Dockerfile path (default: <context>/Dockerfile)
  --variant NAME           Use <context>/Dockerfile.NAME; conflicts with --file
  --tag IMAGE              Tag the build output; may be repeated
  --target STAGE           Select a Dockerfile target
  --platform PLATFORM      Select one concrete platform, e.g. linux/amd64
  --build-arg KEY=VALUE    Pass a build argument; may be repeated
  --cache-mode MODE        compare (default), cold, or warm
  --depth DEPTH            balanced (default), policy, or deep
  --http-capture MODE      none (default), mitmproxy, or burp
  --push                    Push the build result instead of loading it locally
  --output DESTINATION     Select an explicit Buildx output; may be repeated
  --no-load                 Do not load the successful image into local Docker
  --private-json            Print the full private result (sensitive)
  --dry-run                 Print the delegated nosh-guard command
  -h, --help                Show help

CONTEXT defaults to the current directory and must be a local directory.
Advanced Buildx options must follow `--`; profiler-owned options are rejected
by nosh-guard.
EOF
}

build_status_usage() {
  cat <<'EOF'
Usage: nosh.sh build status [options] [context]

Options:
  --run ID                  Show one build-profile run
  --json                    Emit machine-readable status
  --dry-run                 Print the delegated nosh-guard command
  -h, --help                Show help

CONTEXT defaults to the current directory.
EOF
}

build_net_usage() {
  cat <<'EOF'
Usage: nosh.sh build net <command> [options]

Commands:
  learn      Perform a clean build and learn its network requirements
  status     Show build-network candidate state

Run `nosh.sh build net <command> --help` for command-specific options.
EOF
}

build_net_learn_usage() {
  cat <<'EOF'
Usage: nosh.sh build net learn [options] [context] [-- buildx-options...]

Options:
  --file PATH              Dockerfile path (default: <context>/Dockerfile)
  --variant NAME           Use <context>/Dockerfile.NAME; conflicts with --file
  --tag IMAGE              Tag the build output; may be repeated
  --target STAGE           Select a Dockerfile target
  --platform PLATFORM      Select one concrete platform, e.g. linux/amd64
  --build-arg KEY=VALUE    Pass a build argument; may be repeated
  --push                    Push the build result instead of loading it locally
  --output DESTINATION     Select an explicit Buildx output; may be repeated
  --no-load                 Do not load the successful image into local Docker
  --http-capture MODE       none (default), mitmproxy, or burp
  --json                    Print the redacted portable result
  --private-json            Print the full private result (sensitive)
  --dry-run                 Print the delegated nosh-guard command
  -h, --help                Show help

Network learning always uses a clean build. CONTEXT defaults to the current
directory. Advanced Buildx options must follow `--`.
EOF
}

build_net_status_usage() {
  cat <<'EOF'
Usage: nosh.sh build net status [options] [context]

Options:
  --json                    Emit machine-readable status
  --dry-run                 Print the delegated nosh-guard command
  -h, --help                Show help

CONTEXT defaults to the current directory.
EOF
}

net_usage() {
  cat <<'EOF'
Usage: nosh.sh net <command> [options]

Commands:
  learn      Launch a shell and record its outbound network requirements
  audit      Launch with the saved candidate and record would-deny requests
  approve    Review and approve the current candidate network profile
  enforce    Launch with an approved outbound network profile
  status     Show the workspace network profile state
  review     Reopen a learned runtime revision in Policy Review
  apply      Apply a saved review with its exact decision digest

Launch options (learn, audit, and enforce):
  --workload dev|run       Workload (default: dev)
  --agents auto|none|NAMES  Dev homes: codex,claude,gemini,antigravity (default: auto)
  --tool-mode MODE         Applied environment: read-only (default) or implementation
  --codex-home PATH        Custom host Codex home
  --agent-skills ro|rw     External agent skills access (default ro)
  --agent-settings rw      Codex settings are shared read/write
  --agent-plugins rw       Codex plugins are shared read/write
  --agent-baseline FILE@sha256:DIGEST  Pinned dev baseline, net learn only
  -p, --profile NAMES      Comma-separated launcher profiles
  --collab                 Enable Collab
  --no-collab              Disable Collab
  --config PATH            Load an additional Notty config.json layer
  --image IMAGE            Docker image (learn default: nosh)
  --name NAME              Explicit runner name (default is workspace-derived)
  --workdir PATH           Workspace to launch (default: cwd)
  --resolver IP            Explicit runtime resolver; repeatable and saved
  --start-app              Start the bundled /app Notty service
  --no-start-app           Do not start the bundled /app Notty service
  --services NAMES         Isolated companion: collab,notty-mcp (comma separated)
  --service-image IMAGE    Trusted local companion image (default: nosh-service:latest)
  --service-pair FILE      Exact paired launch policy for advanced reviewed launches

Workflow options:
  --duration SECONDS      With net learn, observe headlessly for 1..86400
                          seconds instead of opening an interactive shell
  --revision REVISION      Approve or enforce an exact revision; required for
                           enforce without a TTY
  --reviewer ID            Approval reviewer identity
  --yes                    Confirm approval in a non-interactive shell
  --json                   With timed net learn, emit exact artifact paths,
                           hashes, and timing; with status, emit the receipt
  --repair                 Repair the user-visible status mirror
  --dry-run                Print the delegated nosh-guard command
  --http-capture MODE      With learn: none (default), mitmproxy, or burp
  --no-review              With learn, do not open Policy Review after capture
  -h, --help               Show help

The net workflow manages its own lifecycle and network. It does not accept
--persist, --security-mode, --security-profile-dir, --network, or --publish.
During timed learn, one SIGINT/SIGTERM requests orderly cleanup; repeat it only
to force an emergency exit from a wedged cleanup request.
EOF
}

completion_usage() {
  cat <<'EOF'
Usage: nosh.sh completion bash

Print a Bash completion script to standard output.
EOF
}

die() {
  report_launch_failure "$*"
  exit 1
}

emit_completion() {
  local shell="${1:-}"

  case "$shell" in
    bash)
      if [[ ! -r "$REPO_ROOT/completions/nosh.bash" ]]; then
        die "missing Bash completion script: $REPO_ROOT/completions/nosh.bash"
      fi
      command cat "$REPO_ROOT/completions/nosh.bash"
      ;;
    -h|--help)
      completion_usage
      ;;
    "")
      die "completion requires a shell (supported: bash)"
      ;;
    *)
      die "unsupported completion shell: $shell (supported: bash)"
      ;;
  esac
}

warn() {
  printf 'warning: %s\n' "$*" >&2
}

mark_net_launch_option() {
  local option="$1"

  if [[ "${NET_WORKFLOW:-false}" == "true" ]]; then
    NET_LAUNCH_OPTIONS+=("$option")
  fi
}

reject_net_option() {
  local option="$1"

  if [[ "${NET_WORKFLOW:-false}" == "true" ]]; then
    die "$option is not supported by nosh net; the network workflow manages its own guarded lifecycle"
  fi
}

require_net_workflow_option() {
  local option="$1"

  if [[ "${NET_WORKFLOW:-false}" != "true" ]]; then
    die "$option is available only with nosh net"
  fi
}

validate_net_options() {
  local option

  case "$NET_COMMAND" in
    learn|audit|enforce)
      ;;
    approve|status)
      if ((${#NET_LAUNCH_OPTIONS[@]})); then
        option="${NET_LAUNCH_OPTIONS[0]}"
        die "$option is not supported by nosh net $NET_COMMAND"
      fi
      ;;
  esac

  if [[ -n "$NET_REVISION" \
    && "$NET_COMMAND" != "approve" \
    && "$NET_COMMAND" != "enforce" ]]; then
    die "--revision is supported only by nosh net approve and nosh net enforce"
  fi
  if [[ -n "$NET_HTTP_CAPTURE" && "$NET_COMMAND" != "learn" ]]; then
    die "--http-capture is supported only by nosh net learn"
  fi
  if [[ -n "$NET_DURATION" && "$NET_COMMAND" != "learn" ]]; then
    die "--duration is supported only by nosh net learn"
  fi
  if [[ -n "$NET_EXPECTED_DEPLOYMENT" && "$NET_COMMAND" != "enforce" ]]; then
    die '--expected-deployment is supported only by net enforce'
  fi
  if [[ -n "$NET_INPUT" && "$NET_COMMAND" != "learn" ]]; then
    die '--net-input is supported only by net learn'
  fi
  if [[ -n "$NET_EXPECTED_INPUT_DIGEST" && "$NET_COMMAND" != "audit" && "$NET_COMMAND" != "enforce" ]]; then
    die '--expected-net-input-digest is supported only by net audit/enforce'
  fi
  if [[ -n "$NET_REVIEWER" && "$NET_COMMAND" != "approve" ]]; then
    die "--reviewer is supported only by nosh net approve"
  fi
  if [[ "$NET_YES" == "true" && "$NET_COMMAND" != "approve" ]]; then
    die "--yes is supported only by nosh net approve"
  fi
  if [[ "$NET_JSON" == "true" \
    && "$NET_COMMAND" != "learn" \
    && "$NET_COMMAND" != "status" ]]; then
    die "--json is supported only by nosh net learn and nosh net status"
  fi
  if [[ "$NET_JSON" == "true" \
    && "$NET_COMMAND" == "learn" \
    && -z "$NET_DURATION" ]]; then
    die "nosh net learn --json requires --duration"
  fi
  if [[ "$NET_REPAIR" == "true" && "$NET_COMMAND" != "status" ]]; then
    die "--repair is supported only by nosh net status"
  fi
}

require_value() {
  local option="$1"
  local value="${2:-}"
  if [[ -z "$value" ]]; then
    die "$option requires a value"
  fi
}

validate_net_duration() {
  local value="$1"

  if [[ ! "$value" =~ ^[1-9][0-9]*$ || ${#value} -gt 5 ]]; then
    die "--duration must be an integer from 1 to 86400"
  fi
  if ((10#$value > 86400)); then
    die "--duration must be an integer from 1 to 86400"
  fi
}

resolve_workdir() {
  local requested="$1"
  local resolved

  if [[ ! -d "$requested" ]] || ! resolved="$(cd "$requested" 2>/dev/null && pwd)"; then
    die "invalid workdir: $requested"
  fi
  printf '%s' "$resolved"
}

trim() {
  local value="$1"
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  printf '%s' "$value"
}

sanitize_name_part() {
  local value="${1:-workspace}"
  value="${value//[^A-Za-z0-9_.-]/-}"
  while [[ "$value" == [^A-Za-z0-9]* ]]; do
    value="${value:1}"
  done
  while [[ "$value" == *[^A-Za-z0-9] ]]; do
    value="${value:0:${#value}-1}"
  done
  if [[ -z "$value" ]]; then
    value="workspace"
  fi
  printf '%s' "$value"
}

split_profiles() {
  local list="$1"
  local part
  local parts=()

  IFS=',' read -r -a parts <<< "$list"
  for part in "${parts[@]}"; do
    part="$(trim "$part")"
    if [[ -n "$part" ]]; then
      PROFILES+=("$part")
    fi
  done
}

join_by_comma() {
  local IFS=,
  printf '%s' "$*"
}

make_otp() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 18
  elif [[ -r /dev/urandom ]]; then
    od -An -N18 -tx1 /dev/urandom | tr -d ' \n'
    printf '\n'
  else
    die 'cannot generate OTP; install openssl or provide --otp'
  fi
}

make_basic_auth_password() {
  make_otp
}

workspace_auth_id() {
  local workspace="$1"
  local canonical

  canonical="$(cd -P "$workspace" && pwd)"
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s' "$canonical" | sha256sum | awk '{ print substr($1, 1, 32) }'
  elif command -v shasum >/dev/null 2>&1; then
    printf '%s' "$canonical" | shasum -a 256 | awk '{ print substr($1, 1, 32) }'
  else
    die 'cannot derive workspace auth id; install sha256sum or shasum'
  fi
}

auth_stat() {
  local gnu_format="$1"
  local bsd_format="$2"
  local target="$3"

  if stat -c "$gnu_format" -- "$target" 2>/dev/null; then
    return
  fi
  stat -f "$bsd_format" "$target" 2>/dev/null
}

validate_no_auth_symlink_components() {
  local cursor="$1"

  while [[ -n "$cursor" && "$cursor" != "/" ]]; do
    if [[ -L "$cursor" ]]; then
      die "auth state path must not contain symlinks: $cursor"
    fi
    cursor="$(dirname -- "$cursor")"
  done
}

validate_secure_auth_directory() {
  local target="$1"
  local stat_uid
  local stat_mode

  if [[ -L "$target" || ! -d "$target" ]]; then
    die "auth state directory must be a real directory: $target"
  fi
  read -r stat_uid stat_mode < <(auth_stat '%u %a' '%u %Lp' "$target") \
    || die "cannot inspect auth state directory: $target"
  if [[ "$stat_uid" != "$(id -u)" ]]; then
    die "auth state directory is not owned by the current user: $target"
  fi
  if [[ "$stat_mode" != "700" ]]; then
    die "auth state directory must have mode 0700: $target"
  fi
}

validate_secure_auth_database() {
  local target="$1"
  local stat_uid
  local stat_mode
  local stat_links

  if [[ ! -e "$target" && ! -L "$target" ]]; then
    return
  fi
  if [[ -L "$target" || ! -f "$target" ]]; then
    die "auth database must be a real file: $target"
  fi
  read -r stat_uid stat_mode stat_links < <(auth_stat '%u %a %h' '%u %Lp %l' "$target") \
    || die "cannot inspect auth database: $target"
  if [[ "$stat_uid" != "$(id -u)" ]]; then
    die "auth database is not owned by the current user: $target"
  fi
  if [[ "$stat_mode" != "600" ]]; then
    die "auth database must have mode 0600: $target"
  fi
  if [[ "$stat_links" != "1" ]]; then
    die "auth database must not have multiple hard links: $target"
  fi
}

configure_auth_state_paths() {
  local configured_state_home="${XDG_STATE_HOME:-$HOME/.local/state}"

  if [[ "$configured_state_home" != /* || "$configured_state_home" == "/" ]]; then
    die 'XDG_STATE_HOME must be an absolute path'
  fi
  case "$configured_state_home" in
    *$'\n'*|*:* )
      die 'XDG_STATE_HOME contains characters that cannot be mounted safely'
      ;;
  esac
  AUTH_WORKSPACE_ID="$(workspace_auth_id "$WORKDIR")"
  AUTH_HOST_STATE_HOME="${configured_state_home%/}"
  AUTH_HOST_STATE_DIR="$AUTH_HOST_STATE_HOME/notty/auth/$AUTH_WORKSPACE_ID"
  AUTH_CONTAINER_STATE_DIR="/var/lib/notty-auth"
}

prepare_auth_state_directory() {
  local target
  local parent

  configure_auth_state_paths
  validate_no_auth_symlink_components "$AUTH_HOST_STATE_HOME"
  for target in \
    "$AUTH_HOST_STATE_HOME" \
    "$AUTH_HOST_STATE_HOME/notty" \
    "$AUTH_HOST_STATE_HOME/notty/auth" \
    "$AUTH_HOST_STATE_DIR"; do
    if [[ -e "$target" || -L "$target" ]]; then
      validate_secure_auth_directory "$target"
      continue
    fi
    if [[ "$DRY_RUN" == "true" ]]; then
      continue
    fi
    parent="$(dirname "$target")"
    if [[ ! -d "$parent" ]]; then
      (umask 077 && mkdir -p -- "$parent")
    fi
    (umask 077 && mkdir -m 0700 -- "$target")
    validate_no_auth_symlink_components "$target"
    validate_secure_auth_directory "$target"
  done
  validate_secure_auth_database "$AUTH_HOST_STATE_DIR/auth.sqlite3"
}

shell_quote() {
  local value="$1"
  if [[ "$value" =~ ^[A-Za-z0-9_./:=@,-]+$ ]]; then
    printf '%s' "$value"
  else
    printf "'%s'" "$(printf '%s' "$value" | sed "s/'/'\\\\''/g")"
  fi
}

format_url_host() {
  local host="$1"

  if [[ "$host" == *:* && "$host" != \[*\] ]]; then
    printf '[%s]' "$host"
  else
    printf '%s' "$host"
  fi
}

is_loopback_host() {
  local host="${1#[}"
  local octets=()
  local octet
  host="${host%]}"
  host="${host,,}"

  if [[ "$host" == "localhost" || "$host" == *.localhost || "$host" == "::1" ]]; then
    return 0
  fi
  if [[ ! "$host" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    return 1
  fi
  IFS='.' read -r -a octets <<< "$host"
  if [[ "${octets[0]}" != "127" ]]; then
    return 1
  fi
  for octet in "${octets[@]}"; do
    if [[ ${#octet} -gt 3 || ("$octet" != "0" && "$octet" == 0*) ]]; then
      return 1
    fi
    if ((10#$octet > 255)); then
      return 1
    fi
  done
  return 0
}

parse_normalized_publish() {
  local normalized="$1"
  local parts=()

  PUBLISH_HOST=""
  PUBLISH_PORT=""
  if [[ "$normalized" =~ ^\[([^]]+)\]:([0-9]+):([0-9]+)$ ]]; then
    PUBLISH_HOST="${BASH_REMATCH[1]}"
    PUBLISH_PORT="${BASH_REMATCH[2]}"
    return
  fi

  IFS=':' read -r -a parts <<< "$normalized"
  if ((${#parts[@]} == 2)); then
    PUBLISH_PORT="${parts[0]}"
    return
  fi
  if ((${#parts[@]} >= 3)); then
    PUBLISH_PORT="${parts[${#parts[@]} - 2]}"
    PUBLISH_HOST="$(IFS=:; printf '%s' "${parts[*]:0:${#parts[@]} - 2}")"
    return
  fi
  die "invalid publish specification: $normalized"
}

validate_public_origin() {
  local origin="$1"
  local require_loopback="$2"
  local scheme
  local authority
  local host
  local port=""

  if [[ ! "$origin" =~ ^(http|https)://([^/?#]+)$ ]]; then
    die 'NOTTY_PUBLIC_ORIGIN must be an exact http or https origin without a path, query, or fragment'
  fi
  scheme="${BASH_REMATCH[1]}"
  authority="${BASH_REMATCH[2]}"
  if [[ "$authority" == *@* ]]; then
    die 'NOTTY_PUBLIC_ORIGIN must not contain credentials'
  fi
  if [[ "$authority" =~ ^\[([^]]+)\](:([0-9]+))?$ ]]; then
    host="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[3]:-}"
    if [[ ! "$host" =~ ^[0-9a-f:.]+$ ]]; then
      die 'NOTTY_PUBLIC_ORIGIN contains an invalid IPv6 host'
    fi
  else
    if [[ "$authority" == *:*:* ]]; then
      die 'NOTTY_PUBLIC_ORIGIN IPv6 hosts must use brackets'
    fi
    host="${authority%%:*}"
    if [[ "$authority" == *:* ]]; then
      port="${authority##*:}"
    fi
    if [[ -z "$host" || "$host" != "${host,,}" || ! "$host" =~ ^[a-z0-9.-]+$ ]]; then
      die 'NOTTY_PUBLIC_ORIGIN contains an invalid or non-canonical host'
    fi
  fi
  if [[ -n "$port" ]]; then
    if [[ ! "$port" =~ ^[1-9][0-9]*$ || ${#port} -gt 5 ]]; then
      die 'NOTTY_PUBLIC_ORIGIN contains an invalid port'
    fi
    if ((10#$port > 65535)); then
      die 'NOTTY_PUBLIC_ORIGIN contains an invalid port'
    fi
    if [[ ("$scheme" == "http" && "$port" == "80") \
      || ("$scheme" == "https" && "$port" == "443") ]]; then
      die 'NOTTY_PUBLIC_ORIGIN must omit its scheme default port'
    fi
  fi
  if [[ "$scheme" == "http" ]] && ! is_loopback_host "$host"; then
    die 'NOTTY_PUBLIC_ORIGIN may use HTTP only for a loopback host'
  fi
  if [[ "$require_loopback" == "true" ]] && ! is_loopback_host "$host"; then
    die 'this authentication mode requires a loopback NOTTY_PUBLIC_ORIGIN'
  fi
}

resolve_auth_public_origin() {
  local require_loopback="false"
  local effective_publish_count=0
  local publish
  local normalized
  local derived_host

  if [[ "$NOAUTH_CLI" == "true" \
    || "$NO_OAUTH_CLI" == "true" \
    || "$NO_OTP_AUTH_CLI" == "true" \
    || "$NO_OTP_CLI" == "true" ]]; then
    require_loopback="true"
  fi
  AUTH_REQUIRES_LOOPBACK="$require_loopback"
  LOOPBACK_PUBLICATION="false"

  if [[ "$require_loopback" == "true" && "$NETWORK" == "host" ]]; then
    die '--noauth, --no-oauth, --no-otp-auth, and --no-otp cannot use the host network; loopback exposure is required'
  fi

  if [[ "$require_loopback" == "true" && "$NETWORK" != "none" ]]; then
    for publish in "${PUBLISHES[@]}"; do
      if normalized="$(normalize_publish_spec "$publish")"; then
        parse_normalized_publish "$normalized"
        if [[ -z "$PUBLISH_HOST" ]] || ! is_loopback_host "$PUBLISH_HOST"; then
          die '--noauth, --no-oauth, --no-otp-auth, and --no-otp require every published listener to specify a loopback host'
        fi
        effective_publish_count=$((effective_publish_count + 1))
      fi
    done
    if ((effective_publish_count > 0)); then
      LOOPBACK_PUBLICATION="true"
    fi
  fi

  PUBLIC_ORIGIN="${NOTTY_PUBLIC_ORIGIN:-}"
  if [[ -z "$PUBLIC_ORIGIN" ]]; then
    if normalized="$(first_normalized_publish)"; then
      parse_normalized_publish "$normalized"
      derived_host="${PUBLISH_HOST:-127.0.0.1}"
      PUBLIC_ORIGIN="http://$(format_url_host "$derived_host"):$PUBLISH_PORT"
    else
      PUBLIC_ORIGIN="http://127.0.0.1:$DEFAULT_PORT"
    fi
  fi
  validate_public_origin "$PUBLIC_ORIGIN" "$require_loopback"
}

finalize_auth_mode() {
  OTP="$(trim "$OTP")"
  case "${HTTP_AUTH_ENABLED,,}" in
    1|true|yes|on)
      HTTP_AUTH_ENABLED="true"
      ;;
    *)
      HTTP_AUTH_ENABLED="false"
      ;;
  esac

  if [[ "$HTTP_AUTH_ENABLED" != "true" ]]; then
    NOAUTH_CLI="true"
  fi
  if [[ "$NOAUTH_CLI" == "true" && "$NO_OAUTH_CLI" == "true" ]]; then
    NO_OTP_AUTH_CLI="true"
  fi
  if [[ "$NO_OTP_AUTH_CLI" == "true" && "$NO_OTP_CLI" == "true" ]]; then
    die '--no-otp-auth cannot be combined with --no-otp'
  fi
  if [[ "$NO_OTP_CLI" == "true" && "$OTP_EXPLICIT" == "true" ]]; then
    die '--otp cannot be combined with --no-otp'
  fi

  if [[ "$NO_OTP_AUTH_CLI" == "true" ]]; then
    NOAUTH_CLI="true"
    NO_OAUTH_CLI="true"
  fi
  if [[ "$NOAUTH_CLI" == "true" ]]; then
    HTTP_AUTH_ENABLED="false"
  fi
  if [[ "$NO_OAUTH_CLI" == "true" ]]; then
    OAUTH_ENABLED="false"
  else
    OAUTH_ENABLED="true"
  fi
  if [[ "$NO_OTP_CLI" == "true" ]]; then
    OTP_ENABLED="false"
    OTP=""
  else
    OTP_ENABLED="true"
  fi

  resolve_auth_public_origin
}

print_command() {
  local arg
  local first="true"

  for arg in "$@"; do
    if [[ "$first" == "true" ]]; then
      first="false"
    else
      printf ' '
    fi
    shell_quote "$arg"
  done
  printf '\n'
}

redact_command_environment() {
  local argument
  local key
  local redacted=()

  for argument in "$@"; do
    if [[ "$argument" == *=* ]]; then
      key="${argument%%=*}"
      case "$key" in
        NOTTY_MCP_SPAWN_OTP|NOTTY_BASIC_AUTH_PASSWORD|NOTTY_BASIC_AUTH_VERIFIER|NOTTY_MCP_BEARER_TOKEN|\
        NOTTY_MCP_AUTHORIZATION|NOTTY_AUTHORIZATION|\
        *_API_KEY|*_TOKEN|*_OTP|*_PASSWORD|*_SECRET|*_AUTHORIZATION)
          argument="$key=<redacted>"
          ;;
      esac
    fi
    redacted+=("$argument")
  done
  print_command "${redacted[@]}"
}

print_labeled_command() {
  local label="$1"
  shift

  {
    printf '%s: ' "$label"
    print_command "$@"
  } >&2
}

print_labeled_redacted_command() {
  local label="$1"
  shift

  {
    printf '%s: ' "$label"
    redact_command_environment "$@"
  } >&2
}

unset_server_auth_environment() {
  local key

  while IFS= read -r key; do
    case "$key" in
      NOTTY_OAUTH_*|NOTTY_BASIC_AUTH_*|NOTTY_MCP_SPAWN_OTP*)
        unset "$key"
        ;;
    esac
  done < <(compgen -e)
  unset \
    AUTHORIZATION \
    HTTP_AUTHORIZATION \
    MCP_SPAWN_OTP \
    SPAWN_OTP \
    COLLAB_AGENT_SPAWN_OTP \
    NOTTY_AUTHORIZATION \
    NOTTY_MCP_AUTHORIZATION \
    NOTTY_MCP_BEARER_TOKEN \
    NOTTY_COPILOT_ACCESS_TOKEN \
    NOTTY_COPILOT_MCP_URL \
    NOTTY_NOAUTH \
    NOTTY_NO_OAUTH \
    NOTTY_NO_OTP_AUTH \
    NOTTY_LOOPBACK_PUBLICATION \
    NOTTY_AUTH_STATE_DIR \
    NOTTY_WORKSPACE_ID \
    NOTTY_PUBLIC_ORIGIN
}

normalize_bool_mode() {
  local value="${1:-auto}"

  case "${value,,}" in
    1|true|yes|y|on|start)
      printf 'true'
      ;;
    0|false|no|n|off|none|skip)
      printf 'false'
      ;;
    auto|"")
      printf 'auto'
      ;;
    *)
      die "invalid boolean mode: $value"
      ;;
  esac
}

normalize_switch_bool() {
  local value="$1"
  local label="${2:-value}"

  case "${value,,}" in
    1|true|yes|on)
      printf 'true'
      ;;
    0|false|no|off)
      printf 'false'
      ;;
    *)
      die "$label must be one of: true, false, 1, 0, yes, no, on, off"
      ;;
  esac
}

normalize_security_mode() {
  local value
  value="$(trim "${1-}")"

  case "${value,,}" in
    legacy|learn|audit|enforce)
      printf '%s' "${value,,}"
      ;;
    *)
      die "invalid security mode: ${value:-empty} (expected legacy, learn, audit, or enforce)"
      ;;
  esac
}

read_runtime_collab_python() {
  local config_path="$1"

  python3 - "$config_path" <<'PY'
import json
import sys

path = sys.argv[1]

def fail(message):
    print(f"nosh: invalid Notty config {path}: {message}", file=sys.stderr)
    raise SystemExit(1)

try:
    with open(path, "r", encoding="utf-8") as config_file:
        document = json.load(config_file)
except (OSError, json.JSONDecodeError) as error:
    fail(str(error))

if not isinstance(document, dict):
    fail("root must be a JSON object")
if "schemaVersion" in document and document["schemaVersion"] != 1:
    fail("schemaVersion must be 1")

switches = document.get("switches", {})
if not isinstance(switches, dict):
    fail("switches must be an object")

unknown = sorted(set(switches) - {"collab"})
if unknown:
    fail(f"unknown switch {unknown[0]!r}")
if "collab" not in switches:
    print("unset")
elif type(switches["collab"]) is not bool:
    fail("switches.collab must be a boolean")
else:
    print("true" if switches["collab"] else "false")
PY
}

read_runtime_collab_jq() {
  local config_path="$1"

  jq -er '
    if type != "object" then
      error("root must be a JSON object")
    elif has("schemaVersion") and .schemaVersion != 1 then
      error("schemaVersion must be 1")
    elif has("switches") and (.switches | type) != "object" then
      error("switches must be an object")
    elif ((.switches // {}) | keys_unsorted - ["collab"] | length) > 0 then
      error("unknown switch")
    elif ((.switches // {}) | has("collab") | not) then
      "unset"
    elif (.switches.collab | type) != "boolean" then
      error("switches.collab must be a boolean")
    elif .switches.collab then
      "true"
    else
      "false"
    end
  ' "$config_path"
}

read_runtime_collab() {
  local config_path="$1"

  if command -v python3 >/dev/null 2>&1; then
    read_runtime_collab_python "$config_path"
  elif command -v jq >/dev/null 2>&1; then
    read_runtime_collab_jq "$config_path"
  else
    die 'config.json support requires python3 or jq'
  fi
}

apply_runtime_config_file() {
  local config_path="$1"
  local source="$2"
  local required="${3:-false}"
  local value

  if [[ ! -f "$config_path" ]]; then
    if [[ "$required" == "true" ]]; then
      die "Notty config does not exist: $config_path"
    fi
    return
  fi

  if ! value="$(read_runtime_collab "$config_path")"; then
    die "failed to load Notty config: $config_path"
  fi
  if [[ "$value" != "unset" ]]; then
    COLLAB_ENABLED="$value"
    COLLAB_SOURCE="$source"
  fi
}

resolve_runtime_config() {
  local config_home="${XDG_CONFIG_HOME:-$HOME/.config}"
  local explicit_config=""

  COLLAB_ENABLED="false"
  COLLAB_SOURCE="default"
  apply_runtime_config_file "$REPO_ROOT/config/config.json" "builtin" "true"
  apply_runtime_config_file "$config_home/notty/config.json" "user"
  apply_runtime_config_file "$WORKDIR/.notty/config.json" "workspace"

  if [[ -n "$CONFIG_PATH" ]]; then
    explicit_config="$(resolve_source_path "$CONFIG_PATH")"
    apply_runtime_config_file "$explicit_config" "explicit" "true"
  fi
  if [[ -v NOTTY_COLLAB_ENABLED ]]; then
    COLLAB_ENABLED="$(normalize_switch_bool "$NOTTY_COLLAB_ENABLED" "NOTTY_COLLAB_ENABLED")"
    COLLAB_SOURCE="environment"
  fi
  if [[ -n "$COLLAB_CLI" ]]; then
    COLLAB_ENABLED="$COLLAB_CLI"
    COLLAB_SOURCE="cli"
  fi
}

ensure_collab_profile() {
  local profile

  if [[ "$COLLAB_ENABLED" != "true" ]]; then
    return
  fi

  for profile in "${PROFILES[@]}"; do
    if [[ "$profile" == "agents" ]]; then
      return
    fi
  done

  PROFILES+=("agents")
}

docker_quiet() {
  if [[ "$DRY_RUN" == "true" ]]; then
    redact_command_environment docker "$@"
  else
    docker_action "$@" >/dev/null
  fi
}

docker_cmd() {
  if [[ "$DRY_RUN" == "true" ]]; then
    print_command docker "$@"
  else
    docker_action "$@"
  fi
}

docker_status() {
  if [[ "$DRY_RUN" == "true" ]]; then
    print_command docker "$@"
    return 0
  fi
  docker_action "$@"
}

docker_action() {
  local status=0
  docker "$@" || status=$?
  if ((status != 0)); then
    report_launch_failure "Docker ${1:-operation} returned exit status $status. The cause and final container state have not been established. Inspect its output above, then run docker info and docker ps -a before retrying."
  fi
  return "$status"
}

ensure_local_image() {
  local image="$1"
  local offer_rebuild="${2:-true}"
  local image_name="${image%%:*}"
  local context dockerfile base_user answer
  local image_exists=false
  local username="${USERNAME:-${SUDO_USER:-$(id -un)}}"
  local user_uid="${USER_UID:-${SUDO_UID:-$(id -u)}}"
  local user_gid="${USER_GID:-${SUDO_GID:-$(id -g)}}"
  local -a build_args=()

  [[ "${ENSURED_LOCAL_IMAGE:-}" != "$image" ]] || return 0
  # Preview must work without Docker and never build anything.
  if [[ "$DRY_RUN" == true ]] && ! command -v docker >/dev/null 2>&1; then
    return 0
  fi
  if docker image inspect "$image" >/dev/null 2>&1; then
    image_exists=true
    if [[ "$DRY_RUN" == true || "$offer_rebuild" != true || ! -t 0 || ! -t 1 ]]; then
      ENSURED_LOCAL_IMAGE="$image"
      return 0
    fi
  fi
  # Registry references and digests retain Docker's normal pull behavior.
  [[ "$image" != *@* && "$image_name" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || return 0
  for context in "$WORKDIR" "$REPO_ROOT"; do
    dockerfile="$context/Dockerfile.$image_name"
    if [[ "$context" == "$REPO_ROOT" || ! -f "$dockerfile" ]]; then
      dockerfile="$context/docker/Dockerfile.$image_name"
    fi
    if [[ "$image_name" == nosh-dev && "$context" == "$REPO_ROOT" ]]; then
      dockerfile="$REPO_ROOT/docker/Dockerfile.nosh"
    fi
    [[ -f "$dockerfile" ]] || continue

    if [[ "$image_exists" == true ]]; then
      printf 'nosh: image %s exists. Use existing image [Enter/u] or rebuild [r]? ' "$image" >&2
      IFS= read -r answer || return 1
      case "$answer" in
        r|R|rebuild) ;;
        ''|u|U|use)
          ENSURED_LOCAL_IMAGE="$image"
          return 0
          ;;
        *) printf 'nosh: using existing image\n' >&2; ENSURED_LOCAL_IMAGE="$image"; return 0 ;;
      esac
    fi

    # Our derived images may use either FROM nosh or ARG NOSH_IMAGE=nosh:latest.
    if [[ "$image_name" != nosh && "$image_name" != nosh-dev ]] && rg -qi \
      '^[[:space:]]*(FROM[[:space:]]+nosh(:latest)?([[:space:]]|$)|ARG[[:space:]]+NOSH_IMAGE=nosh(:latest)?[[:space:]]*$)' "$dockerfile"; then
      ensure_local_image nosh false || return $?
      if [[ "$DRY_RUN" != true ]]; then
        base_user="$(docker image inspect --format '{{.Config.User}}' nosh)" || return $?
        [[ -z "$base_user" ]] || username="${base_user%%:*}"
      fi
    fi
    build_args=(build --file "$dockerfile" --tag "$image"
      --build-arg "USERNAME=$username" --build-arg "USER_UID=$user_uid"
      --build-arg "USER_GID=$user_gid")
    if [[ ( "$image_name" == nosh || "$image_name" == nosh-dev ) && "$context" == "$REPO_ROOT" ]]; then
      build_args+=(--target local)
    fi
    printf 'nosh: building image %s from %s\n' "$image" "$dockerfile" >&2
    docker_cmd "${build_args[@]}" "$context" || return $?
    ENSURED_LOCAL_IMAGE="$image"
    return 0
  done
  return 0
}

docker_exec_shell() {
  local exec_args=(exec -it)
  local container_identity="${1:-$NAME}"
  local key

  if [[ -v NOSH_CALLER_TERM || ${TERM@a} == *x* ]]; then
    local caller_term="${NOSH_CALLER_TERM-${TERM-}}"
    exec_args+=(-e "TERM=$caller_term" -e "NOSH_CALLER_TERM=$caller_term")
  else
    exec_args+=(-e TERM -e NOSH_CALLER_TERM)
  fi

  for key in TILIX_ID VTE_VERSION OLLAMA_HOST; do
    if [[ -n "${!key-}" ]]; then
      exec_args+=(-e "$key=${!key}")
    fi
  done

  exec_args+=(-w "$WORKDIR" "$container_identity")
  if [[ "$RESUME_CODEX" == "true" ]]; then
    if [[ "$DRY_RUN" != "true" && -t 0 ]]; then
      local resume_ready
      printf '\nnosh: Copy the OTP and Basic Auth password shown above before continuing.\nPress Enter to open Codex resume… ' >&2
      IFS= read -r resume_ready || return 130
    fi
    local resume_json
    local -a resume_command
    resume_json="$(python3 -I -S "$SCRIPT_DIR/nosh-dev-session.py" --resume-json --workdir "$WORKDIR")" || return $?
    mapfile -d '' -t resume_command < <(python3 -I -S -c \
      'import json,sys; sys.stdout.buffer.write(b"".join(s.encode()+b"\0" for s in json.loads(sys.argv[1])))' "$resume_json")
    exec_args+=("${resume_command[@]}")
  elif (( ${#DEFAULT_DEV_COMMAND[@]} )); then
    exec_args+=("${DEFAULT_DEV_COMMAND[@]}")
  else
    exec_args+=(/bin/bash)
  fi
  docker_status "${exec_args[@]}"
}

container_exists() {
  if [[ "$DRY_RUN" == "true" ]]; then
    return 1
  fi
  docker container inspect "$1" >/dev/null 2>&1
}

assert_container_workload() {
  [[ "$DRY_RUN" != true ]] || return 0
  local actual
  actual=$(docker inspect -f '{{index .Config.Labels "io.notty.guard.workload"}}' "$1") || die 'cannot inspect existing container workload'
  [[ "$actual" == dev || "$actual" == run ]] || die "container $1 has no valid workload; recreate it after profiling"
  [[ "$actual" == "$WORKLOAD" ]] || die "container $1 belongs to workload $actual; choose another name or its workload"
  local container_workspace
  container_workspace=$(docker inspect -f '{{.Config.WorkingDir}}' "$1") || die 'cannot inspect existing container workspace'
  [[ "$container_workspace" == "$(cd -P "$WORKDIR" && pwd)" ]] || die "container $1 belongs to another workspace; select a different --name"
}

container_running() {
  if [[ "$DRY_RUN" == "true" ]]; then
    return 0
  fi
  [[ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null || true)" == "true" ]]
}

password_mount_destination_is_unsafe() {
  local destination="${1%/}"

  [[ -n "$destination" ]] || destination='/'
  if [[ "$destination" != /* ]]; then
    return 0
  fi
  case "$destination" in
    *//*|*/../*|*/..|*/./*|*/.)
      return 0
      ;;
    /|/bin|/bin/*|/sbin|/sbin/*|/usr|/usr/*|/lib*|/etc|/etc/*|\
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*|/run|/run/*|/var|/var/*|\
    /root|/root/*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

expand_home() {
  local value="$1"
  case "$value" in
    "~")
      printf '%s' "$HOME"
      ;;
    "~/"*)
      printf '%s/%s' "$HOME" "${value#\~/}"
      ;;
    *)
      printf '%s' "$value"
      ;;
  esac
}

resolve_source_path() {
  local value
  value="$(expand_home "$1")"
  case "$value" in
    /*)
      printf '%s' "$value"
      ;;
    *)
      printf '%s/%s' "$ORIGINAL_CWD" "$value"
      ;;
  esac
}

expand_target() {
  local value="$1"
  value="${value//\$\{HOME\}/${WORKLOAD_HOME:-$HOME}}"
  value="${value//\$HOME/${WORKLOAD_HOME:-$HOME}}"
  printf '%s' "$value"
}

add_env_value() {
  local key="$1"
  local value="$2"

  if [[ -z "${ENV_VALUES[$key]+x}" ]]; then
    ENV_KEYS+=("$key")
  fi
  ENV_VALUES[$key]="$value"
}

remove_env_value() {
  local key="$1"
  unset 'ENV_VALUES[$key]'
}

add_mount_volume() {
  local source="$1"
  local target="$2"
  local mode="${3:-}"
  local volume

  if [[ -n "$mode" ]]; then
    volume="$source:$target:$mode"
  else
    volume="$source:$target"
  fi

  if [[ -z "${MOUNT_VOLUMES[$target]+x}" ]]; then
    MOUNT_TARGETS+=("$target")
  fi
  MOUNT_VOLUMES[$target]="$volume"
}

add_mount_if_present() {
  local source="$1"
  local target="$2"
  local mode="${3:-}"

  if [[ -e "$source" ]]; then
    add_mount_volume "$source" "$target" "$mode"
  else
    warn "optional mount source missing: $source"
  fi
}

configure_audit_transport() {
  [[ -z "${ENV_VALUES[NOSH_AUDIT_PRODUCER_TOKEN]+x}" ]] \
    || die 'profiles cannot pass the host-only audit producer token into a runner'
  local values=(
    "$AUDIT_FORWARD_SOCKET" "$AUDIT_FORWARD_RUN_ID"
    "$AUDIT_FORWARD_WORKSPACE_KEY" "$AUDIT_FORWARD_REQUIRED"
    "$AUDIT_FORWARD_TRANSPORT"
  )
  local supplied=0
  local value
  for value in "${values[@]}"; do
    [[ -z "$value" ]] || supplied=$((supplied + 1))
  done
  [[ "$supplied" -gt 0 ]] || return 0
  [[ "$supplied" -eq "${#values[@]}" ]] \
    || die 'incomplete internal audit transport configuration'
  [[ "$AUDIT_FORWARD_REQUIRED" == true ]] \
    || die 'forwarded audit transport must be required'
  [[ "$AUDIT_FORWARD_TRANSPORT" == ssh-streamlocal-v1 ]] \
    || die 'unsupported internal audit transport'
  [[ "$AUDIT_FORWARD_RUN_ID" =~ ^[A-Za-z0-9_.-]{1,255}$ ]] \
    || die 'invalid forwarded audit run ID'
  [[ "$AUDIT_FORWARD_RUN_ID" != . && "$AUDIT_FORWARD_RUN_ID" != .. ]] \
    || die 'invalid forwarded audit run ID'
  [[ "$AUDIT_FORWARD_WORKSPACE_KEY" =~ ^[a-f0-9]{64}$ ]] \
    || die 'invalid forwarded audit workspace key'
  [[ "$AUDIT_FORWARD_SOCKET" == /* \
    && "$AUDIT_FORWARD_SOCKET" != *:* \
    && "$AUDIT_FORWARD_SOCKET" != *$'\n'* \
    && "$AUDIT_FORWARD_SOCKET" != *$'\r'* ]] \
    || die 'invalid forwarded audit socket path'
  [[ -S "$AUDIT_FORWARD_SOCKET" ]] \
    || die 'forwarded audit endpoint is not a Unix socket'
  local canonical_socket
  canonical_socket="$(readlink -f -- "$AUDIT_FORWARD_SOCKET")" \
    || die 'cannot resolve forwarded audit socket'
  [[ "$canonical_socket" == "$AUDIT_FORWARD_SOCKET" ]] \
    || die 'forwarded audit socket path must be canonical'
  local socket_identity
  socket_identity="$(stat -Lc '%u:%g:%a' -- "$AUDIT_FORWARD_SOCKET")" \
    || die 'cannot inspect forwarded audit socket'
  [[ "$socket_identity" == "$(id -u):$(id -g):600" ]] \
    || die 'forwarded audit socket must be mode 0600 and owned by the runner user'
  [[ -z "${MOUNT_VOLUMES[/run/nosh-audit.sock]+x}" ]] \
    || die 'a profile conflicts with the protected audit socket target'
  for value in NOSH_AUDIT_SOCKET NOSH_AUDIT_RUN_ID NOSH_AUDIT_WORKSPACE_KEY NOSH_AUDIT_REQUIRED; do
    [[ -z "${ENV_VALUES[$value]+x}" ]] \
      || die "a profile conflicts with protected audit environment $value"
  done
  add_mount_volume "$AUDIT_FORWARD_SOCKET" /run/nosh-audit.sock ro
  add_env_value NOSH_AUDIT_SOCKET /run/nosh-audit.sock
  add_env_value NOSH_AUDIT_RUN_ID "$AUDIT_FORWARD_RUN_ID"
  add_env_value NOSH_AUDIT_WORKSPACE_KEY "$AUDIT_FORWARD_WORKSPACE_KEY"
  add_env_value NOSH_AUDIT_REQUIRED true
  RUN_ARGS+=(--label io.notty.audit.transport=ssh-streamlocal-v1)
}

ensure_mount_source() {
  local source="$1"
  local create="${2:-}"
  local profile_name="$3"

  if [[ -e "$source" ]]; then
    return 0
  fi
  if [[ -z "$create" ]]; then
    return 1
  fi
  if [[ "$DRY_RUN" == "true" ]]; then
    return 0
  fi

  case "${create,,}" in
    file)
      mkdir -p "$(dirname "$source")"
      touch "$source"
      ;;
    dir|directory)
      mkdir -p "$source"
      ;;
    *)
      die "profile $profile_name: unsupported mount create mode $create"
      ;;
  esac
}

add_profile_mount() {
  local profile_name="$1"
  local source_value="$2"
  local target_value="$3"
  local mode="$4"
  local required="$5"
  local create="$6"
  local source
  local target

  case "$source_value" in
    '~/.codex'|'~/.codex/'*)
      agent_selected codex || return 0
      add_codex_mounts
      return 0
      ;;
    '~/.claude'|'~/.claude.json'|'~/.claude/'*) agent_selected claude || return 0 ;;
    '~/.gemini'|'~/.gemini/'*) agent_selected gemini || return 0 ;;
  esac
  source="$(resolve_source_path "$source_value")"
  if ! ensure_mount_source "$source" "$create" "$profile_name"; then
    local message="profile $profile_name: missing mount source $source"
    if [[ "$required" == "true" ]]; then
      die "$message"
    fi
    warn "$message; skipping"
    return
  fi

  if [[ "$target_value" == *'$HOME'* || "$target_value" == *'${HOME}'* ]]; then
    ensure_workload_home || return $?
  fi
  target="$(expand_target "$target_value")"
  add_mount_volume "$source" "$target" "$mode"
}

ensure_file_if_parent_present() {
  local source="$1"
  local parent
  parent="$(dirname "$source")"

  if [[ "$DRY_RUN" == "true" ]]; then
    return
  fi

  if [[ -d "$parent" && ! -e "$source" ]]; then
    if ! touch "$source"; then
      warn "unable to create optional mount source: $source"
    fi
  fi
}

ensure_dir_if_parent_present() {
  local source="$1"
  local parent
  parent="$(dirname "$source")"

  if [[ "$DRY_RUN" == "true" ]]; then
    return
  fi

  if [[ -d "$parent" && ! -e "$source" ]]; then
    if ! mkdir -p "$source"; then
      warn "unable to create optional mount source: $source"
    fi
  fi
}

ensure_workload_home() {
  if [[ -z "$WORKLOAD_HOME" ]]; then
    WORKLOAD_HOME="$(python3 -I -S "$REPO_ROOT/scripts/nosh-image-home.py" "$IMAGE")" || return $?
    add_env_value HOME "$WORKLOAD_HOME"
  fi
}

add_home_mount_if_present() {
  [[ -e "$1" ]] || return 0
  ensure_workload_home || return $?
  add_mount_volume "$1" "$WORKLOAD_HOME/$2" "$3"
}

add_codex_mounts() {
  local codex_state="${CODEX_HOME_OPTION:-$HOME/.codex}"
  [[ -d "$codex_state" ]] || return 0
  ensure_workload_home || return $?
  CODEX_RESOURCES_ACTIVE=true
  add_env_value CODEX_HOME "$WORKLOAD_HOME/.codex"
}

apply_codex_resource_policy() {
  [[ "$CODEX_RESOURCES_ACTIVE" == true ]] || return 0
  add_env_value CODEX_HOME "$WORKLOAD_HOME/.codex"
  local -a policy_args=(policy --home "$HOME" --codex-home "${CODEX_HOME_OPTION:-$HOME/.codex}"
    --target-home "$WORKLOAD_HOME" --workspace "$WORKDIR" --skills "$AGENT_SKILLS"
    --settings "$AGENT_SETTINGS" --plugins "$AGENT_PLUGINS")
  local target source mode result
  for target in "${MOUNT_TARGETS[@]}"; do
    policy_args+=(--bind "${MOUNT_VOLUMES[$target]}")
  done
  result="$(python3 "$REPO_ROOT/scripts/codex-state.py" "${policy_args[@]}")" || return $?
  CODEX_RESOURCE_GENERATION="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["generation"])' <<< "$result")"
  while IFS=$'\t' read -r source target mode; do
    [[ -z "$source" ]] || add_mount_volume "$source" "$target" "$mode"
  done < <(python3 -c 'import json,sys; [print("\t".join(r[k] for k in ("source","target","mode"))) for r in json.load(sys.stdin)["resources"]]' <<< "$result")
  RUN_ARGS+=(--label "io.notty.codex.resources=$AGENT_SKILLS,$AGENT_SETTINGS,$AGENT_PLUGINS"
    --label "io.notty.codex.profile=${CODEX_HOME_OPTION:-$HOME/.codex}"
    --label "io.notty.codex.host-home=$HOME"
    --label "io.notty.codex.target-home=$WORKLOAD_HOME"
    --label "io.notty.codex.generation=$CODEX_RESOURCE_GENERATION"
    --label "io.notty.codex.version=3")
}

agent_selected() {
  [[ "$WORKLOAD" == dev && ( "$AGENT_SELECTION" == auto || ",$AGENT_SELECTION," == *",$1,"* ) ]]
}

add_device_arg() {
  local device="$1"

  if [[ -z "${DEVICE_SEEN[$device]+x}" ]]; then
    DEVICE_SEEN[$device]=1
    DEVICE_PATHS+=("$device")
  fi
}

add_profile_device() {
  local profile_name="$1"
  local glob_value="$2"
  local path_value="$3"
  local required="$4"
  local candidates=()
  local candidate

  if [[ -n "$glob_value" ]]; then
    while IFS= read -r candidate; do
      if [[ -n "$candidate" ]]; then
        candidates+=("$candidate")
      fi
    done < <(compgen -G "$glob_value" || true)
  elif [[ -n "$path_value" ]]; then
    path_value="$(expand_home "$path_value")"
    if [[ -e "$path_value" ]]; then
      candidates+=("$path_value")
    fi
  fi

  if ((${#candidates[@]} == 0)); then
    local selector="${glob_value:-$path_value}"
    local message="profile $profile_name: no devices matched $selector"
    if [[ "$required" == "true" ]]; then
      die "$message"
    fi
    warn "$message; skipping"
    return
  fi

  for candidate in "${candidates[@]}"; do
    add_device_arg "$candidate"
  done
}

collect_profile_config_files() {
  PROFILE_CONFIG_FILES=()

  if [[ ! -e "$BUILTIN_PROFILE_PATH" ]]; then
    die "missing required config: $BUILTIN_PROFILE_PATH"
  fi

  PROFILE_CONFIG_FILES+=("$BUILTIN_PROFILE_PATH")

  if [[ -e "$WORKDIR/nosh.mounts.json" ]]; then
    PROFILE_CONFIG_FILES+=("$WORKDIR/nosh.mounts.json")
  fi

  if [[ -e "$HOME/.config/nosh/nosh.mounts.json" ]]; then
    PROFILE_CONFIG_FILES+=("$HOME/.config/nosh/nosh.mounts.json")
  fi
}

emit_profile_names_jq() {
  jq -r -s '
    reduce .[] as $cfg ({}; . + ($cfg.profiles // {}))
    | keys[]
    | select(test("^[A-Za-z0-9_.-]+$"))
  ' "$@"
}

emit_profile_names_python() {
  python3 - "$@" <<'PY'
import json
import re
import sys

profiles = {}

try:
    for config_file in sys.argv[1:]:
        with open(config_file, "r", encoding="utf-8") as handle:
            profiles.update((json.load(handle).get("profiles") or {}))
except Exception as exc:
    print(f"nosh: failed to parse profile config: {exc}", file=sys.stderr)
    sys.exit(1)

for name in sorted(profiles):
    if re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        print(name)
PY
}

list_profiles() {
  collect_profile_config_files

  if command -v jq >/dev/null 2>&1; then
    emit_profile_names_jq "${PROFILE_CONFIG_FILES[@]}"
  elif command -v python3 >/dev/null 2>&1; then
    emit_profile_names_python "${PROFILE_CONFIG_FILES[@]}"
  else
    die 'profile support requires jq or python3'
  fi
}

emit_profile_records_jq() {
  local profile_csv="$1"
  shift

  jq -r --arg names "$profile_csv" -s '
    def strvalue: if . == null then "" else tostring end;
    (reduce .[] as $cfg ({}; . + ($cfg.profiles // {}))) as $profiles
    | ($names | split(",") | map(select(length > 0)))[] as $name
    | if ($profiles | has($name) | not) then
        error("Unknown profile: \($name)")
      else
        ($profiles[$name]) as $profile
        | (($profile.env // {}) | to_entries[] | ["env", $name, .key, (.value | strvalue)] | @tsv),
          (($profile.mounts // [])[] | ["mount", $name, .source, .target, (.mode // ""), ((.required // false) | tostring), (.create // "")] | @tsv),
          (($profile.devices // [])[] | ["device", $name, (.glob // ""), (.path // ""), ((.required // false) | tostring)] | @tsv)
      end
  ' "$@"
}

emit_profile_records_python() {
  local profile_csv="$1"
  shift

  python3 - "$profile_csv" "$@" <<'PY'
import json
import sys

profile_names = [name for name in sys.argv[1].split(",") if name]
config_files = sys.argv[2:]
profiles = {}

try:
    for config_file in config_files:
        with open(config_file, "r", encoding="utf-8") as handle:
            profiles.update((json.load(handle).get("profiles") or {}))
except Exception as exc:
    print(f"nosh: failed to parse profile config: {exc}", file=sys.stderr)
    sys.exit(1)

for name in profile_names:
    if name not in profiles:
        print(f"nosh: Unknown profile: {name}", file=sys.stderr)
        sys.exit(2)

    profile = profiles.get(name) or {}

    for key, value in (profile.get("env") or {}).items():
        print("\t".join(["env", name, str(key), str(value)]))

    for mount in profile.get("mounts") or []:
        print("\t".join([
            "mount",
            name,
            str(mount.get("source") or ""),
            str(mount.get("target") or ""),
            str(mount.get("mode") or ""),
            str(mount.get("required", False)).lower(),
            str(mount.get("create") or ""),
        ]))

    for device in profile.get("devices") or []:
        print("\t".join([
            "device",
            name,
            str(device.get("glob") or ""),
            str(device.get("path") or ""),
            str(device.get("required", False)).lower(),
        ]))
PY
}

emit_profile_records() {
  local profile_csv="$1"
  shift

  if command -v jq >/dev/null 2>&1; then
    emit_profile_records_jq "$profile_csv" "$@"
  elif command -v python3 >/dev/null 2>&1; then
    emit_profile_records_python "$profile_csv" "$@"
  else
    die 'profile support requires jq or python3'
  fi
}

load_profiles() {
  if ((${#PROFILES[@]} == 0)); then
    return
  fi

  collect_profile_config_files

  local profile_csv
  local records
  profile_csv="$(join_by_comma "${PROFILES[@]}")"

  if ! records="$(emit_profile_records "$profile_csv" "${PROFILE_CONFIG_FILES[@]}")"; then
    exit 1
  fi

  local record_type
  local profile_name
  local first
  local second
  local third
  local fourth
  local fifth

  while IFS=$'\t' read -r record_type profile_name first second third fourth fifth || [[ -n "$record_type" ]]; do
    case "$record_type" in
      env)
        add_env_value "$first" "$second"
        ;;
      mount)
        add_profile_mount "$profile_name" "$first" "$second" "$third" "$fourth" "$fifth"
        ;;
      device)
        add_profile_device "$profile_name" "$first" "$second" "$third"
        ;;
    esac
  done <<< "$records"
}

normalize_publish_spec() {
  local value
  local parts=()
  value="$(trim "$1")"

  if [[ -z "$value" || "${value,,}" == "none" ]]; then
    return 1
  fi

  IFS=':' read -r -a parts <<< "$value"

  if ((${#parts[@]} == 2)) && [[ ! "${parts[0]}" =~ ^[0-9]+$ ]]; then
    printf '%s:%s' "$value" "$DEFAULT_PORT"
  elif [[ "$value" == *:* ]]; then
    printf '%s' "$value"
  else
    printf '%s:%s' "$value" "$DEFAULT_PORT"
  fi
}

add_publish_args() {
  local publish
  local normalized

  if [[ "$NETWORK" == "none" ]]; then
    for publish in "${PUBLISHES[@]}"; do
      if normalized="$(normalize_publish_spec "$publish")"; then
        warn "ignoring --publish $normalized with --network none"
      fi
    done
    return
  fi

  for publish in "${PUBLISHES[@]}"; do
    if normalized="$(normalize_publish_spec "$publish")"; then
      RUN_ARGS+=(-p "$normalized")
    fi
  done
}

first_normalized_publish() {
  local publish
  local normalized

  if [[ "$NETWORK" == "none" ]]; then
    return 1
  fi

  for publish in "${PUBLISHES[@]}"; do
    if normalized="$(normalize_publish_spec "$publish")"; then
      printf '%s' "$normalized"
      return 0
    fi
  done

  return 1
}

get_container_ip() {
  local ip

  if [[ "$DRY_RUN" == "true" ]]; then
    return 1
  fi

  if command -v dgetip >/dev/null 2>&1; then
    while IFS= read -r ip; do
      if [[ -n "$ip" ]]; then
        printf '%s' "$ip"
        return 0
      fi
    done < <(dgetip "$NAME" 2>/dev/null || true)
  fi

  while IFS= read -r ip; do
    if [[ -n "$ip" ]]; then
      printf '%s' "$ip"
      return 0
    fi
  done < <(
    docker inspect -f '{{range .NetworkSettings.Networks}}{{if .IPAddress}}{{println .IPAddress}}{{end}}{{if .GlobalIPv6Address}}{{println .GlobalIPv6Address}}{{end}}{{end}}' "$NAME" 2>/dev/null || true
  )

  return 1
}

print_endpoint() {
  local publish
  local parts=()
  local host="127.0.0.1"
  local port="$DEFAULT_PORT"
  local container_port="$DEFAULT_PORT"
  local container_ip
  local endpoint_host
  local endpoint_port
  local url_host

  if publish="$(first_normalized_publish)"; then
    IFS=':' read -r -a parts <<< "$publish"
    if ((${#parts[@]} == 2)); then
      port="${parts[0]}"
      container_port="${parts[1]}"
    elif ((${#parts[@]} >= 3)); then
      port="${parts[${#parts[@]} - 2]}"
      container_port="${parts[${#parts[@]} - 1]}"
      host="$(IFS=:; printf '%s' "${parts[*]:0:${#parts[@]} - 2}")"
      if [[ -z "$host" ]]; then
        host="127.0.0.1"
      fi
    elif ((${#parts[@]} == 1)); then
      port="${parts[0]}"
    fi

    endpoint_host="$host"
    endpoint_port="$port"
    container_ip="$(get_container_ip || true)"
    if [[ -n "$container_ip" ]]; then
      endpoint_host="$container_ip"
      endpoint_port="$container_port"
    fi
  else
    container_ip="$(get_container_ip || true)"
    if [[ -z "$container_ip" ]]; then
      printf 'notty endpoint: not published\n'
      print_spawn_otp
      return
    fi
    endpoint_host="$container_ip"
    endpoint_port="$DEFAULT_PORT"
  fi
  url_host="$(format_url_host "$endpoint_host")"

  printf 'notty endpoint: http://%s:%s\n' "$url_host" "$endpoint_port"
  if [[ "$HTTP_AUTH_ENABLED" == "true" ]]; then
    printf 'basic auth username: %s\n' "$HTTP_AUTH_USERNAME"
    if [[ "$DRY_RUN" == "true" ]]; then
      printf 'basic auth password: <redacted in dry run>\n'
    else
      printf 'basic auth password: %s\n' "$HTTP_AUTH_PASSWORD"
    fi
  fi
  print_spawn_otp
}

print_spawn_otp() {
  if [[ "$OTP_ENABLED" != "true" ]]; then
    printf 'spawn otp: disabled\n'
  elif [[ "$DRY_RUN" == "true" ]]; then
    printf 'spawn otp: <redacted in dry run>\n'
  else
    printf 'spawn otp: %s\n' "$OTP"
  fi
}

print_app_not_started() {
  printf 'notty endpoint: app service not started\n'
  print_spawn_otp
}

add_default_mounts() {
  if [[ "$AGENT_SELECTION" != auto && "$AGENT_SELECTION" != none && "$WORKLOAD" == dev ]]; then
    local agent source
    IFS=',' read -r -a selected_agents <<< "$AGENT_SELECTION"
    for agent in "${selected_agents[@]}"; do
      source="$HOME/.$agent"
      [[ "$agent" != codex ]] || source="${CODEX_HOME_OPTION:-$HOME/.codex}"
      [[ "$agent" != antigravity ]] || source="$HOME/.gemini/antigravity-cli"
      [[ -d "$source" ]] || die "missing $agent home: $source"
    done
  fi
  if agent_selected codex; then add_codex_mounts; fi
  if agent_selected gemini; then add_home_mount_if_present "$HOME/.gemini" ".gemini" rw; fi
  if [[ "$AGENT_SELECTION" != auto ]] && agent_selected antigravity; then
    add_home_mount_if_present "$HOME/.gemini/antigravity-cli" ".gemini/antigravity-cli" rw
  fi
  if agent_selected claude; then
    add_home_mount_if_present "$HOME/.claude" ".claude" rw
    add_home_mount_if_present "$HOME/.claude.json" ".claude.json" rw
  fi
  add_home_mount_if_present "$HOME/.arduino15" ".arduino15" ro
  add_home_mount_if_present "$HOME/Arduino" "Arduino" ro
  add_home_mount_if_present "$HOME/node_modules" "node_modules" ro
}

flush_collected_args() {
  local key
  local target
  local device

  for key in "${ENV_KEYS[@]}"; do
    if [[ -n "${ENV_VALUES[$key]+x}" ]]; then
      RUN_ARGS+=(-e "$key=${ENV_VALUES[$key]}")
    fi
  done

  for target in "${MOUNT_TARGETS[@]}"; do
    RUN_ARGS+=(-v "${MOUNT_VOLUMES[$target]}")
  done

  for device in "${DEVICE_PATHS[@]}"; do
    RUN_ARGS+=(--device "$device:$device")
  done
}

is_paired_container() {
  local registry_status
  registry_status=0
  python3 -I -S -c 'import sys; sys.path.insert(0, sys.argv[1]+"/lib"); from nosh.runtime_pair import load_pair, PairNotFoundError
try: load_pair(name=sys.argv[2], workdir=sys.argv[3])
except PairNotFoundError: sys.exit(3)
' "$REPO_ROOT" "$NAME" "$WORKDIR" || registry_status=$?
  [[ "$registry_status" != 0 ]] || return 0
  # Invalid records must reach the pair helper, never name-based removal.
  [[ "$registry_status" == 3 ]] || return 0
  local role
  role="$(docker inspect --format '{{index .Config.Labels "io.notty.pair.role"}}' "$NAME" 2>/dev/null)" || return 1
  [[ "$role" == workload ]]
}

attach_container() {
  if [[ "$DRY_RUN" == "true" ]]; then
    docker_cmd start "$NAME"
    docker_exec_shell
    return
  fi

  if ! container_exists "$NAME"; then
    report_launch_failure "Container lookup failed for $NAME. Run docker info to check daemon access, then docker ps -a to confirm whether the selected container exists. Use nosh start if Docker confirms it is absent."
    return 1
  fi
  python3 -I -S "$REPO_ROOT/scripts/nosh-inspection.py" check "${INSPECTION_SELECTION[@]}" --container "$NAME" || return $?
  python3 -I -S "$REPO_ROOT/scripts/nosh-codex-container.py" review --container "$NAME" --workdir "$WORKDIR" || return $?
  if is_paired_container; then
    local pair_identity
    pair_identity="$(python3 -I -S "$REPO_ROOT/scripts/nosh-pair.py" inspect --name "$NAME" --workdir "$WORKDIR" \
      --json "${TOOL_POLICY_ARGS[@]}" | python3 -I -S -c 'import json,sys; print(json.load(sys.stdin)["workloadId"])')"
    if [[ "$AGENT_RESOURCE_POLICY" == true ]]; then
      local actual_pair_policy
      actual_pair_policy="$(docker inspect --format '{{index .Config.Labels "io.notty.codex.resources"}}' "$pair_identity")"
      [[ "$actual_pair_policy" == "$AGENT_SKILLS,$AGENT_SETTINGS,$AGENT_PLUGINS" ]] || die 'Codex access controls changed; recreate the pair'
    fi
    local -a pair_codex_verify=(--container "$pair_identity" --workdir "$WORKDIR")
    if agent_selected codex && [[ -d "${CODEX_HOME_OPTION:-$HOME/.codex}" ]]; then
      pair_codex_verify+=(--expected-profile "${CODEX_HOME_OPTION:-$HOME/.codex}")
    fi
    python3 -I -S "$REPO_ROOT/scripts/nosh-codex-container.py" verify "${pair_codex_verify[@]}"
    [[ "$DETACH" != true ]] || return 0
    docker_exec_shell "$pair_identity"
    return
  fi
  assert_container_workload "$NAME"
  python3 -I -S "$REPO_ROOT/scripts/nosh-tool-policy.py" verify --workdir "$WORKDIR" --container "$NAME" "${TOOL_POLICY_ARGS[@]}" >/dev/null
  if [[ "$AGENT_RESOURCE_POLICY" == true ]]; then
    local actual_policy
    actual_policy="$(docker inspect --format '{{index .Config.Labels "io.notty.codex.resources"}}' "$NAME")"
    [[ "$actual_policy" == "$AGENT_SKILLS,$AGENT_SETTINGS,$AGENT_PLUGINS" ]] || die 'Codex access controls changed; recreate the container'
  fi
  local -a codex_verify=(--container "$NAME" --workdir "$WORKDIR")
  if agent_selected codex && [[ -d "${CODEX_HOME_OPTION:-$HOME/.codex}" ]]; then
    codex_verify+=(--expected-profile "${CODEX_HOME_OPTION:-$HOME/.codex}")
  fi
  python3 -I -S "$REPO_ROOT/scripts/nosh-codex-container.py" verify "${codex_verify[@]}"
  if ! container_running "$NAME"; then
    python3 -I -S "$REPO_ROOT/scripts/nosh-codex-container.py" start "${codex_verify[@]}"
  fi
  python3 -I -S "$REPO_ROOT/scripts/nosh-tool-policy.py" verify --release --workdir "$WORKDIR" --container "$NAME" "${TOOL_POLICY_ARGS[@]}" >/dev/null
  [[ "$DETACH" != true ]] || return 0
  docker_exec_shell
}

set_container_login_password() {
  local guard_labels
  local mount_destination
  local mount_destinations
  local -a exec_args=(
    exec --interactive --tty --user root --workdir /
    --env BASH_ENV=
    --env ENV=
    --env GCONV_PATH=
    --env LD_AUDIT=
    --env LD_DEBUG=
    --env LD_DEBUG_OUTPUT=
    --env LD_LIBRARY_PATH=
    --env LD_PRELOAD=
    --env LOCPATH=
    --env NLSPATH=
    --env PATH=/usr/sbin:/usr/bin:/sbin:/bin
  )

  if [[ "$SECURITY_MODE" != "legacy" ]]; then
    die 'set-login-password is available only for legacy Nosh containers; guarded runners do not accept container login passwords'
  fi

  if [[ "$DRY_RUN" != "true" ]]; then
    if ! container_exists "$NAME"; then
      die "container does not exist: $NAME"
    fi
    if ! container_running "$NAME"; then
      die "container is not running: $NAME"
    fi
    if ! guard_labels="$(docker inspect -f '{{index .Config.Labels "io.notty.guard.managed"}}|{{index .Config.Labels "io.notty.guard.component"}}' "$NAME")"; then
      die "cannot inspect container security labels: $NAME"
    fi
    case "$guard_labels" in
      true\|*|*\|runner)
        die 'set-login-password refuses Nosh Guard-managed runner containers'
        ;;
    esac
    if ! mount_destinations="$(docker inspect -f '{{range .Mounts}}{{println .Destination}}{{end}}' "$NAME")"; then
      die "cannot inspect container mounts: $NAME"
    fi
    while IFS= read -r mount_destination; do
      [[ -n "$mount_destination" ]] || continue
      if password_mount_destination_is_unsafe "$mount_destination"; then
        die "set-login-password refuses container mount over privileged path: $mount_destination"
      fi
    done <<< "$mount_destinations"
  fi

  printf '%s\n' \
    'Set the container account password intended for vlock.' \
    'It is not Notty Basic Auth and is lost when the container is recreated.'
  exec_args+=("$NAME" /usr/local/libexec/notty-set-vlock-password)
  docker_status "${exec_args[@]}"
}

remove_container() {
  if [[ "$DRY_RUN" != true ]] && is_paired_container; then
    python3 -I -S "$REPO_ROOT/scripts/nosh-pair.py" remove --name "$NAME" --workdir "$WORKDIR"
    return
  fi
  if [[ "$DRY_RUN" == "true" ]] || container_exists "$NAME"; then
    docker_cmd rm -f "$NAME"
  else
    printf 'Container does not exist: %s\n' "$NAME"
  fi
}

print_container_logs() {
  if [[ "$DRY_RUN" == "true" ]] || ! container_exists "$NAME"; then
    return
  fi

  printf 'nosh: recent container logs for %s:\n' "$NAME" >&2
  docker logs --tail 120 "$NAME" >&2 || true
}

cleanup_container() {
  if [[ "$PERSIST" == "true" ]]; then
    return
  fi

  if [[ "$DRY_RUN" == "true" ]]; then
    docker_cmd stop --time 20 "$NAME"
    docker_cmd rm "$NAME"
    return
  fi
  if is_paired_container; then
    python3 -I -S "$REPO_ROOT/scripts/nosh-pair.py" remove --name "$NAME" --workdir "$WORKDIR"
    return
  fi

  if ! container_exists "$NAME"; then
    return
  fi
  if container_running "$NAME"; then
    docker stop --time 20 "$NAME" >/dev/null || true
  fi
  docker rm "$NAME" >/dev/null || true
}

resolve_start_app_mode() {
  local physical_workdir

  START_APP="$(normalize_bool_mode "$START_APP")"
  if [[ "$START_APP" != "auto" ]]; then
    return
  fi

  # Guard development and learning default to a shell-only workload. Ordinary
  # Docker launches retain automatic startup and the Notty checkout prompt.
  if [[ "$WORKLOAD" == dev && ( "$SECURITY_MODE" != legacy || "$NET_WORKFLOW" == true ) ]]; then
    START_APP=false
    return
  fi
  if [[ "$WORKLOAD" == run ]]; then START_APP=true; return; fi
  physical_workdir="$(cd -P "$WORKDIR" && pwd)"
  if [[ "$physical_workdir" != "$REPO_ROOT" ]]; then
    START_APP="true"
    return
  fi

  if [[ "$DRY_RUN" == "true" || ! -r /dev/tty ]]; then
    START_APP="false"
    return
  fi

  local answer
  printf 'nosh: cwd is the Notty checkout. Start bundled /app service? [y/N] ' >/dev/tty
  IFS= read -r answer </dev/tty || answer=""
  case "${answer,,}" in
    y|yes)
      START_APP="true"
      ;;
    *)
      START_APP="false"
      ;;
  esac
}

validate_nosh_config_path_value() {
  local key="$1"
  local value="$2"
  local segment
  local -a segments=()

  if [[ -z "$value" || "$value" != /* || "$value" == *//* \
    || ( "$value" != / && "$value" == */ ) \
    || "$value" == *$'\r'* ]]; then
    die "invalid $key in Nosh path configuration: expected a normalized absolute path"
  fi
  IFS=/ read -r -a segments <<<"$value"
  for segment in "${segments[@]}"; do
    if [[ "$segment" == . || "$segment" == .. ]]; then
      die "invalid $key in Nosh path configuration: expected a normalized absolute path"
    fi
  done
  if LC_ALL=C printf '%s' "$value" | LC_ALL=C grep -q '[[:cntrl:]]'; then
    die "invalid $key in Nosh path configuration: control characters are not allowed"
  fi
}

validate_nosh_guard_prefix_value() {
  local value="$1"

  validate_nosh_config_path_value NOSH_GUARD_PREFIX "$value"
  if ((${#value} > 512)) || \
    [[ ! "$value" =~ ^/[A-Za-z0-9][A-Za-z0-9._+-]*(/[A-Za-z0-9][A-Za-z0-9._+-]*)*$ ]]; then
    die "invalid NOSH_GUARD_PREFIX in Nosh path configuration"
  fi
  case "$value" in
    /|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/media|/mnt|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var)
      die "invalid NOSH_GUARD_PREFIX in Nosh path configuration"
      ;;
  esac
}

load_nosh_path_config() {
  local config_home
  local config_path
  local metadata
  local owner
  local mode
  local links
  local line
  local key
  local value
  local line_number=0
  local schema_version=""
  local -A seen=()

  if [[ "$NOSH_PATH_CONFIG_LOADED" == "true" ]]; then
    return
  fi
  NOSH_PATH_CONFIG_LOADED="true"

  if [[ -n "${XDG_CONFIG_HOME:-}" ]]; then
    config_home="$XDG_CONFIG_HOME"
  else
    [[ -n "${HOME:-}" ]] \
      || die "HOME is required when XDG_CONFIG_HOME is not set"
    config_home="$HOME/.config"
  fi
  validate_nosh_config_path_value XDG_CONFIG_HOME "$config_home"
  config_path="$config_home/nosh/paths.conf"
  if [[ ! -e "$config_path" && ! -L "$config_path" ]]; then
    return
  fi
  if [[ -L "$config_path" || ! -f "$config_path" ]]; then
    die "unsafe Nosh path configuration (expected a regular non-symlink): $config_path"
  fi
  metadata="$(stat -Lc '%u %a %h' -- "$config_path" 2>/dev/null)" \
    || die "cannot inspect Nosh path configuration: $config_path"
  read -r owner mode links <<<"$metadata"
  if [[ "$owner" != "$EUID" || "$mode" != 600 || "$links" != 1 ]]; then
    die "unsafe Nosh path configuration (must be owned by uid $EUID, mode 0600, and singly linked): $config_path"
  fi

  while IFS= read -r line || [[ -n "$line" ]]; do
    ((line_number += 1))
    if [[ -z "$line" || "$line" != *=* || "$line" == *$'\r'* ]]; then
      die "malformed Nosh path configuration at $config_path:$line_number"
    fi
    key="${line%%=*}"
    value="${line#*=}"
    case "$key" in
      SCHEMA_VERSION|BIN_DIR|NOSH_BIN|NOSH_GUARD_BIN|NOSH_GUARD_PREFIX|NOSH_GUARD_PRIVILEGED_BIN) ;;
      *) die "unknown Nosh path configuration key at $config_path:$line_number: $key" ;;
    esac
    if [[ -v "seen[$key]" ]]; then
      die "duplicate Nosh path configuration key at $config_path:$line_number: $key"
    fi
    seen["$key"]=1
    case "$key" in
      SCHEMA_VERSION) schema_version="$value" ;;
      BIN_DIR) NOSH_PATH_CONFIG_BIN_DIR="$value" ;;
      NOSH_BIN) NOSH_PATH_CONFIG_NOSH_BIN="$value" ;;
      NOSH_GUARD_BIN) NOSH_PATH_CONFIG_GUARD_BIN="$value" ;;
      NOSH_GUARD_PREFIX) NOSH_PATH_CONFIG_GUARD_PREFIX="$value" ;;
      NOSH_GUARD_PRIVILEGED_BIN) NOSH_PATH_CONFIG_PRIVILEGED_BIN="$value" ;;
    esac
  done <"$config_path"

  for key in \
    SCHEMA_VERSION \
    BIN_DIR \
    NOSH_BIN \
    NOSH_GUARD_BIN \
    NOSH_GUARD_PREFIX \
    NOSH_GUARD_PRIVILEGED_BIN
  do
    if [[ ! -v "seen[$key]" ]]; then
      die "missing Nosh path configuration key in $config_path: $key"
    fi
  done
  if [[ "$schema_version" != 1 ]]; then
    die "unsupported Nosh path configuration schema in $config_path: $schema_version"
  fi
  validate_nosh_config_path_value BIN_DIR "$NOSH_PATH_CONFIG_BIN_DIR"
  validate_nosh_config_path_value NOSH_BIN "$NOSH_PATH_CONFIG_NOSH_BIN"
  validate_nosh_config_path_value NOSH_GUARD_BIN "$NOSH_PATH_CONFIG_GUARD_BIN"
  validate_nosh_guard_prefix_value "$NOSH_PATH_CONFIG_GUARD_PREFIX"
  validate_nosh_config_path_value \
    NOSH_GUARD_PRIVILEGED_BIN "$NOSH_PATH_CONFIG_PRIVILEGED_BIN"
  if [[ "$NOSH_PATH_CONFIG_PRIVILEGED_BIN" \
    != "$NOSH_PATH_CONFIG_GUARD_PREFIX/bin/nosh-guard" ]]; then
    die "inconsistent NOSH_GUARD_PREFIX and NOSH_GUARD_PRIVILEGED_BIN in $config_path"
  fi

  NOSH_PATH_CONFIG_PRESENT="true"
}

resolve_nosh_guard_bin() {
  local candidate="${NOSH_GUARD_BIN:-}"
  local resolved

  if [[ -n "$candidate" ]]; then
    if [[ "$candidate" == */* ]]; then
      if [[ ! -x "$candidate" ]]; then
        die "nosh guard is not executable: $candidate"
      fi
      GUARD_BIN="$candidate"
      return
    fi
    if resolved="$(type -P "$candidate" 2>/dev/null)"; then
      GUARD_BIN="$resolved"
      return
    fi
    die "nosh guard command not found: $candidate"
  fi

  load_nosh_path_config
  candidate="$NOSH_PATH_CONFIG_GUARD_BIN"
  if [[ -n "$candidate" ]]; then
    if [[ ! -x "$candidate" ]]; then
      die "configured Nosh Guard is not executable: $candidate (rerun $REPO_ROOT/scripts/nosh.sh install)"
    fi
    GUARD_BIN="$candidate"
    return
  fi

  candidate="$REPO_ROOT/bin/nosh-guard"
  if [[ -x "$candidate" ]]; then
    GUARD_BIN="$candidate"
    return
  fi

  if resolved="$(type -P nosh-guard 2>/dev/null)"; then
    GUARD_BIN="$resolved"
    return
  fi

  die "guarded commands require nosh-guard; run $REPO_ROOT/scripts/nosh.sh install or set NOSH_GUARD_BIN"
}

dry_run_nosh_guard_bin() {
  local candidate="${NOSH_GUARD_BIN:-}"
  local resolved

  if [[ -n "$candidate" ]]; then
    printf '%s' "$candidate"
    return
  fi

  load_nosh_path_config
  candidate="$NOSH_PATH_CONFIG_GUARD_BIN"
  if [[ -n "$candidate" ]]; then
    printf '%s' "$candidate"
    return
  fi

  candidate="$REPO_ROOT/bin/nosh-guard"
  if [[ -x "$candidate" ]]; then
    printf '%s' "$candidate"
    return
  fi

  if resolved="$(type -P nosh-guard 2>/dev/null)"; then
    printf '%s' "$resolved"
    return
  fi

  printf 'nosh-guard'
}

resolve_setup_guard_bin() {
  local report check_status=0
  # The ordinary launcher may resolve checkout JS. Setup's sudo boundary must
  # instead use the installer check's protected root-owned helper and ancestry.
  report="$(bash "$REPO_ROOT/scripts/install-nosh-launchers.sh" --check-json)" || check_status=$?
  ((check_status <= 1)) || die 'Guard installation status could not be verified'
  GUARD_BIN="$(printf '%s' "$report" | python3 -I -S -c '
import json, sys
r = json.load(sys.stdin)
if r.get("guardReady") is not True:
    sys.exit("Guard is not ready: " + str(r.get("guardDetail", "run nosh install")))
print(r["guardPrefix"] + "/bin/nosh-guard")
')" || die 'Install/start the protected Guard with nosh install before a managed setup launch'
}

resolve_build_context() {
  local requested="${1:-.}"
  local resolved

  if [[ ! -d "$requested" ]] \
    || ! resolved="$(cd -P "$requested" 2>/dev/null && pwd)"; then
    die "invalid build context: $requested"
  fi
  printf '%s' "$resolved"
}

delegate_build_to_nosh_guard() {
  local dry_run="$1"
  shift
  local guard_command=("$@")

  if [[ "$dry_run" == "true" ]]; then
    local inserted="false"
    local argument
    local -a dry_run_command=()
    for argument in "${guard_command[@]}"; do
      if [[ "$argument" == "--" && "$inserted" == "false" ]]; then
        dry_run_command+=(--dry-run)
        inserted="true"
      fi
      dry_run_command+=("$argument")
    done
    if [[ "$inserted" == "false" ]]; then
      dry_run_command+=(--dry-run)
    fi
    local redact_next=""
    local redacted_value
    local -a redacted_command=()
    for argument in "${dry_run_command[@]}"; do
      if [[ -n "$redact_next" ]]; then
        case "$redact_next" in
          build-arg)
            redacted_value="${argument%%=*}=<redacted>"
            ;;
          secret)
            redacted_value="<redacted>"
            ;;
          ssh)
            redacted_value="<redacted>"
            ;;
        esac
        redacted_command+=("$redacted_value")
        redact_next=""
        continue
      fi
      case "$argument" in
        --build-arg|--secret|--ssh)
          redacted_command+=("$argument")
          redact_next="${argument#--}"
          ;;
        --build-arg=*)
          redacted_value="${argument#--build-arg=}"
          redacted_command+=("--build-arg=${redacted_value%%=*}=<redacted>")
          ;;
        --secret=*)
          redacted_command+=("--secret=<redacted>")
          ;;
        --ssh=*)
          redacted_command+=("--ssh=<redacted>")
          ;;
        *)
          redacted_command+=("$argument")
          ;;
      esac
    done
    local guard_binary
    guard_binary="$(dry_run_nosh_guard_bin)" || return $?
    print_command "$guard_binary" "${redacted_command[@]}"
    return
  fi

  resolve_nosh_guard_bin
  unset_server_auth_environment
  exec "$GUARD_BIN" "${guard_command[@]}"
}

run_build_profile_command() {
  local workflow="$1"
  shift
  local context=""
  local dry_run="false"
  local file_seen="false"
  local variant_seen="false"
  local platform_seen="false"
  local target_seen="false"
  local cache_mode_seen="false"
  local depth_seen="false"
  local http_capture_seen="false"
  local passthrough="false"
  local option
  local value
  local -a guard_command=(build)
  local -a build_options=()
  local -a buildx_options=()

  if [[ "$workflow" == "profile" ]]; then
    guard_command+=(profile)
  else
    guard_command+=(net learn)
  fi

  while [[ $# -gt 0 ]]; do
    if [[ "$passthrough" == "true" ]]; then
      buildx_options+=("$1")
      shift
      continue
    fi

    option="$1"
    case "$option" in
      --)
        passthrough="true"
        shift
        ;;
      -h|--help)
        if [[ "$workflow" == "profile" ]]; then
          build_profile_usage
        else
          build_net_learn_usage
        fi
        return 0
        ;;
      --file)
        require_value "$option" "${2:-}"
        if [[ "$file_seen" == "true" ]]; then
          die "--file may be specified only once"
        fi
        file_seen="true"
        build_options+=(--file "$2")
        shift 2
        ;;
      --file=*)
        value="${option#--file=}"
        require_value "--file" "$value"
        if [[ "$file_seen" == "true" ]]; then
          die "--file may be specified only once"
        fi
        file_seen="true"
        build_options+=(--file "$value")
        shift
        ;;
      --variant)
        require_value "$option" "${2:-}"
        if [[ "$variant_seen" == "true" ]]; then
          die "--variant may be specified only once"
        fi
        variant_seen="true"
        build_options+=(--variant "$2")
        shift 2
        ;;
      --variant=*)
        value="${option#--variant=}"
        require_value "--variant" "$value"
        if [[ "$variant_seen" == "true" ]]; then
          die "--variant may be specified only once"
        fi
        variant_seen="true"
        build_options+=(--variant "$value")
        shift
        ;;
      --tag|--build-arg|--output)
        require_value "$option" "${2:-}"
        build_options+=("$option" "$2")
        shift 2
        ;;
      --tag=*|--build-arg=*|--output=*)
        value="${option#*=}"
        require_value "${option%%=*}" "$value"
        build_options+=("${option%%=*}" "$value")
        shift
        ;;
      --target)
        require_value "$option" "${2:-}"
        if [[ "$target_seen" == "true" ]]; then
          die "--target may be specified only once"
        fi
        target_seen="true"
        build_options+=(--target "$2")
        shift 2
        ;;
      --target=*)
        value="${option#--target=}"
        require_value "--target" "$value"
        if [[ "$target_seen" == "true" ]]; then
          die "--target may be specified only once"
        fi
        target_seen="true"
        build_options+=(--target "$value")
        shift
        ;;
      --platform)
        require_value "$option" "${2:-}"
        value="$2"
        if [[ "$platform_seen" == "true" ]]; then
          die "--platform may select only one platform"
        fi
        if [[ "$value" == *,* ]]; then
          die "--platform must select exactly one platform"
        fi
        platform_seen="true"
        build_options+=(--platform "$value")
        shift 2
        ;;
      --platform=*)
        value="${option#--platform=}"
        require_value "--platform" "$value"
        if [[ "$platform_seen" == "true" || "$value" == *,* ]]; then
          die "--platform must select exactly one platform"
        fi
        platform_seen="true"
        build_options+=(--platform "$value")
        shift
        ;;
      --cache-mode)
        if [[ "$workflow" != "profile" ]]; then
          die "--cache-mode is not supported by nosh build net learn; network learning always performs a clean build"
        fi
        require_value "$option" "${2:-}"
        value="$2"
        if [[ "$cache_mode_seen" == "true" ]]; then
          die "--cache-mode may be specified only once"
        fi
        case "$value" in
          compare|cold|warm) ;;
          *) die "invalid --cache-mode: $value (expected compare, cold, or warm)" ;;
        esac
        cache_mode_seen="true"
        build_options+=(--cache-mode "$value")
        shift 2
        ;;
      --cache-mode=*)
        if [[ "$workflow" != "profile" ]]; then
          die "--cache-mode is not supported by nosh build net learn; network learning always performs a clean build"
        fi
        value="${option#--cache-mode=}"
        require_value "--cache-mode" "$value"
        if [[ "$cache_mode_seen" == "true" ]]; then
          die "--cache-mode may be specified only once"
        fi
        case "$value" in
          compare|cold|warm) ;;
          *) die "invalid --cache-mode: $value (expected compare, cold, or warm)" ;;
        esac
        cache_mode_seen="true"
        build_options+=(--cache-mode "$value")
        shift
        ;;
      --depth)
        if [[ "$workflow" != "profile" ]]; then
          die "--depth is not supported by nosh build net learn"
        fi
        require_value "$option" "${2:-}"
        value="$2"
        if [[ "$depth_seen" == "true" ]]; then
          die "--depth may be specified only once"
        fi
        case "$value" in
          balanced|policy|deep) ;;
          *) die "invalid --depth: $value (expected balanced, policy, or deep)" ;;
        esac
        depth_seen="true"
        build_options+=(--depth "$value")
        shift 2
        ;;
      --depth=*)
        if [[ "$workflow" != "profile" ]]; then
          die "--depth is not supported by nosh build net learn"
        fi
        value="${option#--depth=}"
        require_value "--depth" "$value"
        if [[ "$depth_seen" == "true" ]]; then
          die "--depth may be specified only once"
        fi
        case "$value" in
          balanced|policy|deep) ;;
          *) die "invalid --depth: $value (expected balanced, policy, or deep)" ;;
        esac
        depth_seen="true"
        build_options+=(--depth "$value")
        shift
        ;;
      --http-capture)
        require_value "$option" "${2:-}"
        if [[ "$http_capture_seen" == "true" ]]; then
          die "--http-capture may be specified only once"
        fi
        case "$2" in
          none|mitmproxy|burp) ;;
          *) die "invalid --http-capture: $2 (expected none, mitmproxy, or burp)" ;;
        esac
        http_capture_seen="true"
        build_options+=(--http-capture "$2")
        shift 2
        ;;
      --http-capture=*)
        value="${option#--http-capture=}"
        require_value "--http-capture" "$value"
        if [[ "$http_capture_seen" == "true" ]]; then
          die "--http-capture may be specified only once"
        fi
        case "$value" in
          none|mitmproxy|burp) ;;
          *) die "invalid --http-capture: $value (expected none, mitmproxy, or burp)" ;;
        esac
        http_capture_seen="true"
        build_options+=(--http-capture "$value")
        shift
        ;;
      --push|--no-load|--private-json)
        build_options+=("$option")
        shift
        ;;
      --json)
        if [[ "$workflow" != "net-learn" ]]; then
          die "--json is supported only by nosh build net learn"
        fi
        build_options+=("$option")
        shift
        ;;
      --dry-run)
        dry_run="true"
        shift
        ;;
      -*)
        die "unknown nosh build option: $option (advanced Buildx options must follow --)"
        ;;
      *)
        if [[ -n "$context" ]]; then
          die "nosh build accepts exactly one context directory"
        fi
        context="$option"
        shift
        ;;
    esac
  done

  if [[ "$file_seen" == "true" && "$variant_seen" == "true" ]]; then
    die "--file and --variant are mutually exclusive"
  fi

  context="$(resolve_build_context "${context:-.}")"
  guard_command+=("${build_options[@]}" "$context")
  if ((${#buildx_options[@]})); then
    guard_command+=(-- "${buildx_options[@]}")
  fi
  delegate_build_to_nosh_guard "$dry_run" "${guard_command[@]}"
}

run_build_status_command() {
  local workflow="$1"
  shift
  local context=""
  local dry_run="false"
  local run_seen="false"
  local -a guard_command=(build)

  if [[ "$workflow" == "status" ]]; then
    guard_command+=(status)
  else
    guard_command+=(net status)
  fi

  while [[ $# -gt 0 ]]; do
    case "$1" in
      -h|--help)
        if [[ "$workflow" == "status" ]]; then
          build_status_usage
        else
          build_net_status_usage
        fi
        return 0
        ;;
      --run)
        if [[ "$workflow" != "status" ]]; then
          die "--run is supported only by nosh build status"
        fi
        require_value "$1" "${2:-}"
        if [[ "$run_seen" == "true" ]]; then
          die "--run may be specified only once"
        fi
        run_seen="true"
        guard_command+=(--run "$2")
        shift 2
        ;;
      --run=*)
        if [[ "$workflow" != "status" ]]; then
          die "--run is supported only by nosh build status"
        fi
        local run_id="${1#--run=}"
        require_value "--run" "$run_id"
        if [[ "$run_seen" == "true" ]]; then
          die "--run may be specified only once"
        fi
        run_seen="true"
        guard_command+=(--run "$run_id")
        shift
        ;;
      --json)
        guard_command+=(--json)
        shift
        ;;
      --dry-run)
        dry_run="true"
        shift
        ;;
      -*)
        die "unknown nosh build status option: $1"
        ;;
      *)
        if [[ -n "$context" ]]; then
          die "nosh build status accepts exactly one context directory"
        fi
        context="$1"
        shift
        ;;
    esac
  done

  context="$(resolve_build_context "${context:-.}")"
  guard_command+=("$context")
  delegate_build_to_nosh_guard "$dry_run" "${guard_command[@]}"
}

run_build_command() {
  case "${1:-}" in
    profile)
      shift
      run_build_profile_command profile "$@"
      ;;
    status)
      shift
      run_build_status_command status "$@"
      ;;
    net)
      shift
      case "${1:-}" in
        learn)
          shift
          run_build_profile_command net-learn "$@"
          ;;
        status)
          shift
          run_build_status_command net-status "$@"
          ;;
        -h|--help)
          build_net_usage
          ;;
        "")
          build_net_usage >&2
          die "build net requires a command: learn or status"
          ;;
        *)
          build_net_usage >&2
          die "unknown build net command: $1"
          ;;
      esac
      ;;
    -h|--help)
      build_usage
      ;;
    "")
      build_usage >&2
      die "build requires a command: profile, status, or net"
      ;;
    *)
      build_usage >&2
      die "unknown build command: $1"
      ;;
  esac
}

delegate_to_nosh_guard() {
  [[ "$DETACH" != true ]] || die '--detach currently requires --security-mode legacy'
  local guard_profile_csv
  local guard_config_path
  local guard_command=(
    run
    --workload "$WORKLOAD"
    --mode "$SECURITY_MODE"
    --image "$IMAGE"
    --name "$NAME"
    --workdir "$WORKDIR"
    --action "$COMMAND"
  )
  if [[ -n "$NETWORK" ]]; then
    die "--network is not supported in secure mode; the guard creates one isolated network per run"
  fi
  if ((${#PUBLISHES[@]})); then
    die "--publish is not supported in secure mode; use the authenticated mTLS gateway"
  fi
  if [[ "$NO_OTP_AUTH_CLI" == "true" ]]; then
    die '--no-otp-auth is not available in Guard mTLS mode'
  fi
  if [[ "$NOAUTH_CLI" == "true" ]]; then
    warn "--noauth has no effect in secure mode; guarded runners never receive legacy HTTP credentials"
  fi
  if [[ "$NO_OAUTH_CLI" == "true" ]]; then
    warn "--no-oauth has no effect in secure mode; Guard mTLS remains mandatory"
  fi
  if [[ "$NO_OTP_CLI" == "true" ]]; then
    warn "--no-otp has no effect in secure mode; guarded runners remain OTP-locked"
  fi
  if [[ -n "$OTP" ]]; then
    warn "--otp has no effect in secure mode; guarded runners never receive the legacy spawn OTP"
  fi

  if [[ "$WORKLOAD" == dev ]]; then guard_command+=(--agents "$AGENT_SELECTION"); fi
  if [[ -n "$TOOL_MODE" ]]; then guard_command+=(--tool-mode "$TOOL_MODE"); fi
  if [[ -n "$CODEX_HOME_OPTION" && "$WORKLOAD" == dev ]]; then guard_command+=(--codex-home "$CODEX_HOME_OPTION"); fi
  if [[ "$AGENT_RESOURCE_POLICY" == true ]]; then
    guard_command+=(--agent-skills "$AGENT_SKILLS" --agent-settings "$AGENT_SETTINGS" --agent-plugins "$AGENT_PLUGINS")
  fi

  case "$COMMAND" in
    start|recreate)
      resolve_start_app_mode

      if ((${#PROFILES[@]})); then
        guard_profile_csv="$(join_by_comma "${PROFILES[@]}")"
        guard_command+=(--profile "$guard_profile_csv")
      fi
      if [[ -n "$CONFIG_PATH" ]]; then
        guard_config_path="$(resolve_source_path "$CONFIG_PATH")"
        guard_command+=(--config "$guard_config_path")
      fi
      if [[ "$COLLAB_ENABLED" == "true" ]]; then
        guard_command+=(--collab)
      else
        guard_command+=(--no-collab)
      fi
      if [[ -n "$SECURITY_PROFILE_DIR" ]]; then
        guard_command+=(--profile-dir "$SECURITY_PROFILE_DIR")
      fi
      if [[ -n "$SERVICE_PROFILE_DIR" ]]; then
        guard_command+=(--service-profile-dir "$SERVICE_PROFILE_DIR")
      fi
      if [[ "$PERSIST" == "true" ]]; then
        guard_command+=(--persist)
      fi
      if [[ "$START_APP" == "true" ]]; then
        guard_command+=(--start-app)
      else
        guard_command+=(--no-start-app)
      fi
      if [[ "$COLLAB_ENABLED" == "true" || "$START_APP" == "true" ]]; then
        guard_command+=(--service-image "${NOSH_SERVICE_IMAGE:-nosh-service:latest}")
      fi
      ;;
  esac

  if [[ "$DRY_RUN" == "true" ]]; then
    guard_command+=(--dry-run)
    local guard_binary
    guard_binary="$(dry_run_nosh_guard_bin)" || return $?
    print_command "$guard_binary" "${guard_command[@]}"
    return
  fi

  resolve_nosh_guard_bin
  # Secure runners never consume legacy HTTP credentials or the spawn OTP.
  # Keep these out of the root-owned management process as well as the runner.
  unset_server_auth_environment
  exec "$GUARD_BIN" "${guard_command[@]}"
}

launch_yes_no() {
  local answer
  while true; do
    read -r -p "$1 [Y/n]: " answer || exit 0
    case "$answer" in
      ''|y|Y|yes|YES|Yes) return 0 ;;
      n|N|no|NO|No) return 1 ;;
      *) printf 'Please answer y or n.\n' ;;
    esac
  done
}

offer_saved_network_policy() {
  [[ "$COMMAND" == start && "$NET_WORKFLOW" == false \
    && "$SECURITY_MODE_EXPLICIT" == false && "$RESUME_CODEX" == false \
    && "$DRY_RUN" == false && "$PROFILE_LIST" == false \
    && -t 0 && -t 1 ]] || return 0
  command -v python3 >/dev/null || return 0
  local hint status selected answer argument
  local authority=() values=()
  hint="$(python3 -I -S "$REPO_ROOT/scripts/nosh-launch-policy.py" discover "$WORKDIR" "$WORKLOAD")" || return 0
  printf '\nSaved network profile found for %q\n%s\n' "$WORKDIR" "$hint"
  if ! launch_yes_no 'Run with existing policy'; then
    if launch_yes_no 'Profile new run'; then
      # Let the network command validate every caller option; never discard overrides.
      local original=("${LAUNCH_ARGUMENTS[@]}")
      [[ "${original[0]:-}" != start ]] || original=("${original[@]:1}")
      exec bash "$REPO_ROOT/scripts/nosh.sh" net learn "${original[@]}" --workdir "$WORKDIR"
    fi
    if launch_yes_no 'Run without policy'; then
      printf 'This run has no Guard network policy enforcement. Saved policy retained.\n'
      return 0
    fi
    exit 0
  fi
  # Reject legacy-only options before any privileged inspection or launch.
  for argument in "${LAUNCH_ARGUMENTS[@]}"; do
    case "$argument" in
      --network|--network=*|--publish|--publish=*|-P|--persist|--security-profile-dir|--security-profile-dir=*)
        die "$argument is not supported with a network policy; retry without that option" ;;
    esac
  done
  resolve_nosh_guard_bin
  if ((EUID != 0)); then
    read -r -p 'Allow sudo to verify the applied policy and launch with enforcement? [y/N] ' answer || exit 0
    [[ "$answer" == y || "$answer" == Y ]] || exit 0
    authority=(sudo --)
  fi
  status="$(unset_server_auth_environment; "${authority[@]}" "$GUARD_BIN" net status --workdir "$WORKDIR" --workload "$WORKLOAD" --json)" \
    || die 'Policy status check failed; no container was launched. Open nosh setup.'
  selected="$(printf '%s' "$status" | python3 -I -S "$REPO_ROOT/scripts/nosh-launch-policy.py" activation "$WORKDIR" "$WORKLOAD")" \
    || die 'No verified applied policy selected; no container was launched.'
  mapfile -t values <<< "$selected"
  printf 'Applied image: %s\nPolicy revision: %s\nDeployment: %s\n' "${values[2]}" "${values[0]}" "${values[1]}"
  NET_WORKFLOW=true
  NET_COMMAND=enforce
  NET_REVISION="${values[0]}"
  NET_EXPECTED_DEPLOYMENT="${values[1]}"
  NET_AUTHORITY=("${authority[@]}")
}

delegate_net_to_nosh_guard() {
  local guard_profile_csv
  local guard_config_path
  local guard_command=(
    net
    "$NET_COMMAND"
    --workload "$WORKLOAD"
    --workdir "$WORKDIR"
  )

  if [[ "$AGENTS_EXPLICIT" == true ]]; then guard_command+=(--agents "$AGENT_SELECTION"); fi
  if [[ -n "$NET_APPLICATION_LAUNCH" ]]; then guard_command+=(--application-launch "$NET_APPLICATION_LAUNCH"); fi
  if [[ -n "$NET_SERVICES" ]]; then guard_command+=(--services "$NET_SERVICES"); fi
  if [[ -n "$NET_SERVICE_IMAGE" ]]; then guard_command+=(--service-image "$NET_SERVICE_IMAGE"); fi
  if [[ -n "$NET_SERVICE_PAIR" ]]; then guard_command+=(--service-pair "$NET_SERVICE_PAIR"); fi
  if [[ -n "$NET_INPUT" ]]; then guard_command+=(--net-input "$NET_INPUT"); fi
  if [[ -n "$NET_EXPECTED_INPUT_DIGEST" ]]; then guard_command+=(--expected-net-input-digest "$NET_EXPECTED_INPUT_DIGEST"); fi
  if [[ -n "$TOOL_MODE" ]]; then guard_command+=(--tool-mode "$TOOL_MODE"); fi
  if [[ -n "$CODEX_HOME_OPTION" && "$WORKLOAD" == dev ]]; then guard_command+=(--codex-home "$CODEX_HOME_OPTION"); fi
  if [[ "$AGENT_RESOURCE_POLICY" == true ]]; then
    guard_command+=(--agent-skills "$AGENT_SKILLS" --agent-settings "$AGENT_SETTINGS" --agent-plugins "$AGENT_PLUGINS")
  fi
  for baseline in "${AGENT_BASELINES[@]}"; do guard_command+=(--agent-baseline "$baseline"); done
  case "$NET_COMMAND" in
    learn)
      guard_command+=(--image "$IMAGE")
      guard_command+=(--review-output)
      if [[ -n "$NET_HTTP_CAPTURE" ]]; then guard_command+=(--http-capture "$NET_HTTP_CAPTURE"); fi
      if [[ -n "$NET_DURATION" ]]; then
        guard_command+=(--duration "$NET_DURATION")
      fi
      if [[ "$NAME_EXPLICIT" == "true" ]]; then
        guard_command+=(--name "$NAME")
      fi
      if ((${#PROFILES[@]})); then
        guard_profile_csv="$(join_by_comma "${PROFILES[@]}")"
        guard_command+=(--profile "$guard_profile_csv")
      fi
      if [[ -n "$CONFIG_PATH" ]]; then
        guard_config_path="$(resolve_source_path "$CONFIG_PATH")"
        guard_command+=(--config "$guard_config_path")
      fi
      if [[ "$COLLAB_ENABLED" == "true" ]]; then
        guard_command+=(--collab)
      else
        guard_command+=(--no-collab)
      fi
      if [[ "$START_APP" == "true" ]]; then
        guard_command+=(--start-app)
      else
        guard_command+=(--no-start-app)
      fi
      ;;
    audit|enforce)
      if [[ "$IMAGE_EXPLICIT" == "true" ]]; then
        guard_command+=(--image "$IMAGE")
      fi
      if [[ "$NAME_EXPLICIT" == "true" ]]; then
        guard_command+=(--name "$NAME")
      fi
      if [[ "$PROFILE_EXPLICIT" == "true" \
        || ("$COLLAB_EXPLICIT" == "true" && "$COLLAB_CLI" == "true") ]] \
        && ((${#PROFILES[@]})); then
        guard_profile_csv="$(join_by_comma "${PROFILES[@]}")"
        guard_command+=(--profile "$guard_profile_csv")
      fi
      if [[ "$CONFIG_EXPLICIT" == "true" ]]; then
        guard_config_path="$(resolve_source_path "$CONFIG_PATH")"
        guard_command+=(--config "$guard_config_path")
      fi
      if [[ "$COLLAB_EXPLICIT" == "true" ]]; then
        if [[ "$COLLAB_CLI" == "true" ]]; then
          guard_command+=(--collab)
        else
          guard_command+=(--no-collab)
        fi
      fi
      if [[ "$START_APP_EXPLICIT" == "true" ]]; then
        if [[ "$START_APP" == "true" ]]; then
          guard_command+=(--start-app)
        else
          guard_command+=(--no-start-app)
        fi
      fi
      ;;
  esac

  if ((${#NET_RESOLVERS[@]})); then
    for resolver_value in "${NET_RESOLVERS[@]}"; do
      guard_command+=(--resolver "$resolver_value")
    done
  fi

  if [[ -n "$NET_REVISION" ]]; then
    guard_command+=(--revision "$NET_REVISION")
  fi
  if [[ -n "$NET_EXPECTED_DEPLOYMENT" ]]; then
    guard_command+=(--expected-deployment "$NET_EXPECTED_DEPLOYMENT")
  fi
  if [[ -n "$NET_REVIEWER" ]]; then
    guard_command+=(--reviewer "$NET_REVIEWER")
  fi
  if [[ "$NET_YES" == "true" ]]; then
    guard_command+=(--yes)
  fi
  if [[ "$NET_JSON" == "true" ]]; then
    guard_command+=(--json)
  fi
  if [[ "$NET_REPAIR" == "true" ]]; then
    guard_command+=(--repair)
  fi

  if [[ "$NO_OTP_AUTH_CLI" == "true" ]]; then
    die '--no-otp-auth is not available in Guard mTLS mode'
  fi
  if [[ "$NOAUTH_CLI" == "true" ]]; then
    warn "--noauth has no effect in the net workflow; guarded runners never receive legacy HTTP credentials"
  fi
  if [[ "$NO_OAUTH_CLI" == "true" ]]; then
    warn "--no-oauth has no effect in the net workflow; Guard mTLS remains mandatory"
  fi
  if [[ "$NO_OTP_CLI" == "true" ]]; then
    warn "--no-otp has no effect in the net workflow; guarded runners remain OTP-locked"
  fi
  if [[ -n "$OTP" ]]; then
    warn "--otp has no effect in the net workflow; guarded runners never receive the legacy spawn OTP"
  fi

  if [[ "$DRY_RUN" == "true" ]]; then
    guard_command+=(--dry-run)
    local guard_binary
    guard_binary="$(dry_run_nosh_guard_bin)" || return $?
    print_command "$guard_binary" "${guard_command[@]}"
    return
  fi

  if [[ -n "$NET_APPLICATION_LAUNCH" || -n "$NET_SERVICES" || -n "$NET_SERVICE_PAIR" ]]; then
    resolve_setup_guard_bin
    if ((EUID != 0)); then NET_AUTHORITY=(sudo --); fi
  else
    resolve_nosh_guard_bin
  fi
  # The workflow command and every runner it creates are credentialless.
  unset_server_auth_environment
  if [[ "$NET_COMMAND" == learn && "$NET_JSON" == false && "$NET_NO_REVIEW" == false && "$NET_HTTP_CAPTURE" != mitmproxy ]]; then
    "${NET_AUTHORITY[@]}" "$GUARD_BIN" "${guard_command[@]}"
    bash "$REPO_ROOT/scripts/nosh-net-review.sh" review --workdir "$WORKDIR" --workload "$WORKLOAD" \
      || warn "learning was saved; reopen it with nosh net review --workdir $(shell_quote "$WORKDIR")"
    if [[ -n "$NET_SERVICES" || -n "$NET_SERVICE_PAIR" || "$COLLAB_ENABLED" == true || "$START_APP" == true ]]; then
      bash "$REPO_ROOT/scripts/nosh-net-review.sh" review --role service --workdir "$WORKDIR" --workload "$WORKLOAD" \
        || warn "service learning was saved; reopen it with nosh net review --role service --workdir $(shell_quote "$WORKDIR")"
    fi
    return
  fi
  exec "${NET_AUTHORITY[@]}" "$GUARD_BIN" "${guard_command[@]}"
}

build_container_command() {
  local command

  if [[ "$START_APP" == "true" ]]; then
    command="cd $(shell_quote "$APP_WORKDIR") && exec env MCP_TRANSPORT=sse node server.js"
  else
    command="trap 'exit 0' TERM INT; while sleep 3600; do :; done"
  fi

  CONTAINER_COMMAND=(/bin/bash -lc "$command")
}

start_container() {
  resolve_start_app_mode
  if container_exists "$NAME"; then
    if [[ "$START_APP" == true || "$COLLAB_ENABLED" == true ]] && ! is_paired_container; then
      die 'existing container has no isolated service pair; preserve its data, then recreate it before enabling services'
    fi
    if (( ${#ALLOWED_MCP_TOOLS[@]} )); then
      die '--allow-mcp-tool changes container startup; use nosh recreate with the same options'
    fi
    assert_container_workload "$NAME"
    attach_container
    return
  fi

  if [[ "$START_APP" == true || "$COLLAB_ENABLED" == true || -n "$INSPECTION_CONFIG" ]]; then
    if [[ "$DRY_RUN" != true ]] && ! docker image inspect -- "$IMAGE" >/dev/null 2>&1; then
      die "provide the local workload image $IMAGE before starting this workload"
    fi
  else
    ensure_local_image "$IMAGE" || return $?
  fi
  prepare_auth_state_directory

  RUN_ARGS=(
    run
    -d
    --init
  )

  RUN_ARGS+=(
    --name "$NAME"
    --hostname "$NAME"
    --workdir "$WORKDIR"
    -v "$WORKDIR:$WORKDIR"
    -e "NOTTY_APP_WORKDIR=$APP_WORKDIR"
    -e "NOTTY_WORKDIR=$WORKDIR"
    -e "NOSH_WORKLOAD=$WORKLOAD"
    --label "io.notty.guard.workload=$WORKLOAD"
  )
  if [[ -n "$INSPECTION_CONFIG" ]]; then
    RUN_ARGS+=(--label "io.notty.setup.http-inspection=$INSPECTION_FINGERPRINT")
    if [[ "$DRY_RUN" == true ]]; then
      printf 'nosh: Guard will prepare HTTP inspection, bind the new container, and supervise it through exit.\n'
    fi
  fi

  add_publish_args

  if [[ -n "$NETWORK" ]]; then
    RUN_ARGS+=(--network "$NETWORK")
  fi

  add_default_mounts
  add_env_value "OLLAMA_HOST" "$DEFAULT_OLLAMA_HOST"
  add_env_value \
    "NOTTY_MCP_SPAWN_OTP_TTL_SECONDS" \
    "$DEFAULT_MCP_SPAWN_OTP_TTL_SECONDS"
  load_profiles
  if [[ -n "${TERM:-}" ]]; then
    add_env_value TERM "$TERM"
  fi
  configure_audit_transport
  apply_codex_resource_policy
  if [[ -n "${OLLAMA_HOST:-}" ]]; then
    add_env_value "OLLAMA_HOST" "$OLLAMA_HOST"
  fi
  if [[ -n "${NOTTY_MCP_SPAWN_OTP_TTL_SECONDS:-}" ]]; then
    add_env_value \
      "NOTTY_MCP_SPAWN_OTP_TTL_SECONDS" \
      "$NOTTY_MCP_SPAWN_OTP_TTL_SECONDS"
  fi
  local auth_env_key
  for auth_env_key in "${ENV_KEYS[@]}"; do
    case "$auth_env_key" in
      NOTTY_OAUTH_*|NOTTY_MCP_BEARER_TOKEN|NOTTY_MCP_AUTHORIZATION|NOTTY_AUTHORIZATION)
        remove_env_value "$auth_env_key"
        ;;
    esac
  done
  if [[ "$HTTP_AUTH_ENABLED" != "true" ]]; then
    remove_env_value "NOTTY_BASIC_AUTH_USERNAME"
    remove_env_value "NOTTY_BASIC_AUTH_PASSWORD"
    remove_env_value "NOTTY_BASIC_AUTH_VERIFIER"
  fi
  if [[ "$OTP_ENABLED" != "true" ]]; then
    remove_env_value "NOTTY_MCP_SPAWN_OTP"
  fi
  if [[ -v NOTTY_COLLAB_UNSANDBOXED ]]; then
    local collab_unsandboxed
    if ! collab_unsandboxed="$(
      normalize_switch_bool "$NOTTY_COLLAB_UNSANDBOXED" "NOTTY_COLLAB_UNSANDBOXED"
    )"; then
      return 1
    fi
    add_env_value "NOTTY_COLLAB_UNSANDBOXED" "$collab_unsandboxed"
  fi
  add_mount_volume "$AUTH_HOST_STATE_DIR" "$AUTH_CONTAINER_STATE_DIR" rw
  add_env_value "NOTTY_AUTH_STATE_DIR" "$AUTH_CONTAINER_STATE_DIR"
  add_env_value "NOTTY_WORKSPACE_ID" "$AUTH_WORKSPACE_ID"
  add_env_value "NOTTY_PUBLIC_ORIGIN" "$PUBLIC_ORIGIN"
  add_env_value "NOTTY_NOAUTH" "$NOAUTH_CLI"
  add_env_value "NOTTY_NO_OAUTH" "$NO_OAUTH_CLI"
  add_env_value "NOTTY_NO_OTP_AUTH" "$NO_OTP_AUTH_CLI"
  add_env_value "NOTTY_LOOPBACK_PUBLICATION" "$LOOPBACK_PUBLICATION"
  add_env_value "NOTTY_OAUTH_ENABLED" "$OAUTH_ENABLED"
  add_env_value "NOTTY_BASIC_AUTH_ENABLED" "$HTTP_AUTH_ENABLED"
  add_env_value "NOTTY_MCP_SPAWN_OTP_ENABLED" "$OTP_ENABLED"
  if [[ "$HTTP_AUTH_ENABLED" == "true" ]]; then
    add_env_value "NOTTY_BASIC_AUTH_USERNAME" "$HTTP_AUTH_USERNAME"
    remove_env_value "NOTTY_BASIC_AUTH_PASSWORD"
    local basic_verifier
    basic_verifier="$(printf '%s' "$HTTP_AUTH_PASSWORD" | python3 "$REPO_ROOT/scripts/basic-auth-verifier.py")" \
      || die 'Unable to create Basic password verifier (Python 3 with scrypt is required)'
    add_env_value "NOTTY_BASIC_AUTH_VERIFIER" "$basic_verifier"
  fi
  if [[ "$OTP_ENABLED" == "true" ]]; then
    add_env_value "NOTTY_MCP_SPAWN_OTP" "$OTP"
  fi
  if [[ "$AUTH_REQUIRES_LOOPBACK" == "true" \
    && "$LOOPBACK_PUBLICATION" != "true" ]]; then
    add_env_value "NOTTY_BIND_HOST" "127.0.0.1"
  fi
  add_env_value "NOTTY_COLLAB_ENABLED" "$COLLAB_ENABLED"
  if (( ${#ALLOWED_MCP_TOOLS[@]} )); then
    add_env_value "NOTTY_MCP_ALLOWED_TOOLS" "$(join_by_comma "${ALLOWED_MCP_TOOLS[@]}")"
    printf 'nosh: MCP tool filter active: %s\n' \
      "$(join_by_comma "${ALLOWED_MCP_TOOLS[@]}")" >&2
  fi
  add_env_value "NOTTY_NOSH_PROFILES" "$(join_by_comma "${PROFILES[@]}")"
  flush_collected_args

  resolve_start_app_mode
  build_container_command

  if [[ "$START_APP" == true || "$COLLAB_ENABLED" == true ]]; then
    local pair_services=()
    [[ "$COLLAB_ENABLED" != true ]] || pair_services+=(collab)
    [[ "$START_APP" != true ]] || pair_services+=(notty-mcp)
    local pair_launch
    pair_launch="$(python3 -I -S -c 'import json,sys; print(json.dumps(sys.argv[1:]))' \
      docker "${RUN_ARGS[@]}" "$IMAGE" node /app/scripts/nosh-services.mjs \
      --services "$(join_by_comma "${pair_services[@]}")" -- /bin/bash -c \
      'trap "exit 0" TERM INT; while sleep 3600; do :; done')"
    if [[ "$DRY_RUN" == true ]]; then
      printf 'nosh: isolated service pair (workload + trusted service image), credentials issued by nosh auth.\n'
      printf 'nosh: selected services: %s; workload image: %q; service image: %q; profiles: %q\n' \
        "$(join_by_comma "${pair_services[@]}")" "$IMAGE" "${NOSH_SERVICE_IMAGE:-nosh-service:latest}" \
        "$(join_by_comma "${PROFILES[@]}")"
      return 0
    fi
    python3 -I -S "$REPO_ROOT/scripts/nosh-pair.py" start --workdir "$WORKDIR" --launch-json "$pair_launch" "${TOOL_POLICY_ARGS[@]}" "${INSPECTION_ARGS[@]}"
    [[ "$DETACH" != true ]] || return 0
    local pair_status=0
    attach_container || pair_status=$?
    cleanup_container
    return "$pair_status"
  fi

  if [[ "$DRY_RUN" != "true" ]]; then
    print_labeled_redacted_command \
      "nosh docker run" docker "${RUN_ARGS[@]}" "$IMAGE" "${CONTAINER_COMMAND[@]}"
  fi
  local codex_volume="${MOUNT_VOLUMES[$WORKLOAD_HOME/.codex]:-}"
  # Every Codex workload holds the original profile lease for its lifetime.
  if [[ "$DRY_RUN" != true && "$CODEX_RESOURCES_ACTIVE" == true && -n "$codex_volume" ]]; then
    python3 "$REPO_ROOT/scripts/codex-state.py" launch --codex-home "${CODEX_HOME_OPTION:-$HOME/.codex}" --workspace "$WORKDIR" --target-home "$WORKLOAD_HOME" --generation "$CODEX_RESOURCE_GENERATION" --skills "$AGENT_SKILLS" --settings "$AGENT_SETTINGS" --plugins "$AGENT_PLUGINS" -- python3 -I -S "$REPO_ROOT/scripts/nosh-tool-policy.py" launch --workdir "$WORKDIR" "${TOOL_POLICY_ARGS[@]}" "${INSPECTION_ARGS[@]}" -- "${RUN_ARGS[@]}" "$IMAGE" "${CONTAINER_COMMAND[@]}"
  else
    if [[ "$DRY_RUN" == true ]]; then
      docker_quiet "${RUN_ARGS[@]}" "$IMAGE" "${CONTAINER_COMMAND[@]}"
      printf 'nosh: startup will adapt and verify any applied environment policy before releasing the workload.\n'
    else
      python3 -I -S "$REPO_ROOT/scripts/nosh-tool-policy.py" launch --workdir "$WORKDIR" "${TOOL_POLICY_ARGS[@]}" "${INSPECTION_ARGS[@]}" -- "${RUN_ARGS[@]}" "$IMAGE" "${CONTAINER_COMMAND[@]}"
    fi
  fi
  if [[ "$DRY_RUN" != "true" ]]; then
    sleep 1
  fi
  if [[ "$DRY_RUN" != "true" ]] && ! container_running "$NAME"; then
    report_launch_failure "Container exited before shell attach: $NAME. Inspect its state and startup logs with docker inspect and docker logs using this container name before retrying."
    print_container_logs
    cleanup_container
    return 1
  fi
  if [[ "$START_APP" == "true" ]]; then
    print_endpoint
  else
    print_app_not_started
  fi

  [[ "$DETACH" != true ]] || return 0

  set +e
  docker_exec_shell
  local status=$?
  set -e

  cleanup_container

  return "$status"
}

run_auth_reset() {
  local reset_args

  prepare_auth_state_directory
  reset_args=(
    run
    --rm
    --network none
    --read-only
    --cap-drop ALL
    --security-opt no-new-privileges
    --user "$(id -u):$(id -g)"
    --tmpfs /tmp:rw,nosuid,nodev,noexec,mode=0700
    -v "$AUTH_HOST_STATE_DIR:$AUTH_CONTAINER_STATE_DIR:rw"
    -e "NOTTY_AUTH_STATE_DIR=$AUTH_CONTAINER_STATE_DIR"
    -e "NOTTY_WORKSPACE_ID=$AUTH_WORKSPACE_ID"
    -e "NOTTY_WORKDIR=$WORKDIR"
    "$IMAGE"
    node /app/scripts/auth-state-cli.mjs reset
  )

  if [[ "$DRY_RUN" == "true" ]]; then
    redact_command_environment docker "${reset_args[@]}"
    return
  fi
  docker "${reset_args[@]}"
}

run_guard_auth_reset() {
  local -a guard_command=(auth reset --workdir "$WORKDIR")

  if [[ "$DRY_RUN" == "true" ]]; then
    guard_command+=(--dry-run)
    local guard_binary
    guard_binary="$(dry_run_nosh_guard_bin)" || return $?
    print_command "$guard_binary" "${guard_command[@]}"
    return
  fi

  resolve_nosh_guard_bin
  unset_server_auth_environment
  exec "$GUARD_BIN" "${guard_command[@]}"
}

run_auth_otp() {
  local otp_args

  prepare_auth_state_directory
  otp_args=(
    run
    --rm
    --network none
    --read-only
    --cap-drop ALL
    --security-opt no-new-privileges
    --user "$(id -u):$(id -g)"
    --tmpfs /tmp:rw,nosuid,nodev,noexec,mode=0700
    -v "$AUTH_HOST_STATE_DIR:$AUTH_CONTAINER_STATE_DIR:rw"
    -e "NOTTY_AUTH_STATE_DIR=$AUTH_CONTAINER_STATE_DIR"
    -e "NOTTY_WORKSPACE_ID=$AUTH_WORKSPACE_ID"
    -e "NOTTY_WORKDIR=$WORKDIR"
    -e "NOTTY_MCP_SPAWN_OTP_ENABLED=true"
    -e "NOTTY_MCP_SPAWN_OTP_TTL_SECONDS=$DEFAULT_MCP_SPAWN_OTP_TTL_SECONDS"
    "$IMAGE"
    node /app/scripts/auth-state-cli.mjs otp
  )

  if [[ "$DRY_RUN" == "true" ]]; then
    redact_command_environment docker "${otp_args[@]}"
    return
  fi
  docker "${otp_args[@]}"
}

if [[ "${1:-}" == "completion" ]]; then
  shift
  if [[ $# -ne 1 ]]; then
    if [[ $# -eq 0 ]]; then
      die "completion requires a shell (supported: bash)"
    fi
    die "completion accepts exactly one shell (supported: bash)"
  fi
  emit_completion "$1"
  exit 0
fi

if [[ "${1:-}" == "capture" ]]; then
  resolve_nosh_guard_bin
  exec "$GUARD_BIN" "$@"
fi

if [[ "${1:-}" == "build" ]]; then
  shift
  run_build_command "$@"
  exit $?
fi

if [[ "${1:-}" == "review" || "${1:-}" == "policy" || "${1:-}" == "gateway" || "${1:-}" == "audit" ]]; then
  delegated_command="$1"
  shift
  resolve_nosh_guard_bin
  unset_server_auth_environment
  exec "$GUARD_BIN" "$delegated_command" "$@"
fi

COMMAND="start"
DETACH=false
INSPECTION_SELECTION=()
INSPECTION_ARGS=()
INSPECTION_CONFIG=''
RESUME_CODEX="false"
SHELL_SESSION=false
DEFAULT_DEV_COMMAND=()
WORKLOAD="dev"
AGENT_SELECTION="auto"
AGENTS_EXPLICIT="false"
CODEX_HOME_OPTION="${CODEX_HOME:-}"
CODEX_HOME_EXPLICIT=false
AGENT_RESOURCE_POLICY=false
CODEX_RESOURCES_ACTIVE=false
CODEX_RESOURCE_GENERATION=""
WORKLOAD_HOME=""
AGENT_SKILLS=ro
AGENT_SETTINGS=rw
AGENT_PLUGINS=rw
AGENT_BASELINES=()
NET_WORKFLOW="false"
NET_COMMAND=""
NET_HTTP_CAPTURE=""
NET_DURATION=""
NET_DURATION_SEEN="false"
NET_REVISION=""
NET_EXPECTED_DEPLOYMENT=""
NET_APPLICATION_LAUNCH=""
NET_SERVICES=""
NET_SERVICE_IMAGE=""
NET_SERVICE_PAIR=""
NET_INPUT=""
NET_EXPECTED_INPUT_DIGEST=""
NET_AUTHORITY=()
NET_REVIEWER=""
NET_YES="false"
NET_JSON="false"
NET_NO_REVIEW="false"
NET_REPAIR="false"
DEFAULT_SOURCE_IMAGE=nosh
[[ ${NOSH_SOURCE_KIND:-installed} != development ]] || DEFAULT_SOURCE_IMAGE=nosh-dev
IMAGE="${NOSH_IMAGE:-$DEFAULT_SOURCE_IMAGE}"
NETWORK=""
TOOL_MODE=""
TOOL_POLICY_ARGS=()
ALLOWED_MCP_TOOLS=()
SECURITY_MODE="legacy"
SECURITY_MODE_EXPLICIT="false"
SECURITY_PROFILE_DIR="${NOSH_GUARD_PROFILE_DIR:-}"
SERVICE_PROFILE_DIR="${NOSH_GUARD_SERVICE_PROFILE_DIR:-}"
OTP="${NOTTY_MCP_SPAWN_OTP:-}"
OTP_EXPLICIT="false"
OTP_ENABLED="true"
WORKDIR="$PWD"
APP_WORKDIR="${NOSH_APP_WORKDIR:-/app}"
START_APP="${NOSH_START_APP:-auto}"
PERSIST="false"
NAME=""
DRY_RUN="false"
HTTP_AUTH_ENABLED="${NOTTY_BASIC_AUTH_ENABLED:-true}"
HTTP_AUTH_USERNAME="${NOTTY_BASIC_AUTH_USERNAME:-notty}"
HTTP_AUTH_PASSWORD="${NOTTY_BASIC_AUTH_PASSWORD:-}"
NOAUTH_CLI="false"
NO_OAUTH_CLI="false"
NO_OTP_AUTH_CLI="false"
NO_OTP_CLI="false"
OAUTH_ENABLED="true"
PUBLIC_ORIGIN=""
AUTH_REQUIRES_LOOPBACK="false"
LOOPBACK_PUBLICATION="false"
AUTH_WORKSPACE_ID=""
AUTH_HOST_STATE_HOME=""
AUTH_HOST_STATE_DIR=""
AUTH_CONTAINER_STATE_DIR=""
AUTH_GUARD_MODE="false"
CONFIG_PATH="${NOTTY_CONFIG:-}"
COLLAB_CLI=""
COLLAB_ENABLED="false"
COLLAB_SOURCE="default"
PUBLISHES=()
PROFILES=()
PROFILE_LIST="false"
PROFILE_CONFIG_FILES=()
RUN_ARGS=()
ENV_KEYS=()
MOUNT_TARGETS=()
DEVICE_PATHS=()
NET_LAUNCH_OPTIONS=()
NET_RESOLVERS=()
IMAGE_EXPLICIT="false"
NAME_EXPLICIT="false"
PROFILE_EXPLICIT="false"
CONFIG_EXPLICIT="false"
COLLAB_EXPLICIT="false"
START_APP_EXPLICIT="false"
declare -A ENV_VALUES=()
declare -A MOUNT_VOLUMES=()
declare -A DEVICE_SEEN=()

AUDIT_FORWARD_SOCKET="${NOSH_AUDIT_SOCKET:-}"
AUDIT_FORWARD_RUN_ID="${NOSH_AUDIT_RUN_ID:-}"
AUDIT_FORWARD_WORKSPACE_KEY="${NOSH_AUDIT_WORKSPACE_KEY:-}"
AUDIT_FORWARD_REQUIRED="${NOSH_AUDIT_REQUIRED:-}"
AUDIT_FORWARD_TRANSPORT="${NOSH_AUDIT_TRANSPORT:-}"

if [[ "${1:-}" == "auth" ]]; then
  shift
  case "${1:-}" in
    otp)
      COMMAND="auth-otp"
      shift
      ;;
    reset)
      COMMAND="auth-reset"
      shift
      ;;
    -h|--help)
      auth_usage
      exit 0
      ;;
    "")
      auth_usage >&2
      die 'auth requires a command: otp or reset'
      ;;
    *)
      auth_usage >&2
      die "unknown auth command: $1"
      ;;
  esac
fi

if [[ "${1:-}" == "net" ]]; then
  NET_WORKFLOW="true"
  shift
  case "${1:-}" in
    learn|audit|approve|enforce|status)
      NET_COMMAND="$1"
      shift
      ;;
    -h|--help)
      net_usage
      exit 0
      ;;
    "")
      net_usage >&2
      die "net requires a command: learn, audit, approve, enforce, or status"
      ;;
    *)
      net_usage >&2
      die "unknown net command: $1"
      ;;
  esac
fi

if [[ $# -gt 0 ]]; then
  case "$1" in
    start|attach|stop|rm|recreate|set-login-password)
      if [[ "$NET_WORKFLOW" == "true" ]]; then
        die "lifecycle command $1 is not supported after nosh net $NET_COMMAND"
      fi
      COMMAND="$1"
      shift
      ;;
  esac
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --workload|--agents|--codex-home|--agent-baseline|--agent-skills|--agent-settings|--agent-plugins)
      require_value "$1" "${2:-}"
      case "$1" in
        --agent-skills) AGENT_SKILLS="$2"; AGENT_RESOURCE_POLICY=true ;;
        --agent-settings) AGENT_SETTINGS="$2"; AGENT_RESOURCE_POLICY=true ;;
        --agent-plugins) AGENT_PLUGINS="$2"; AGENT_RESOURCE_POLICY=true ;;
        --workload) WORKLOAD="$2" ;;
        --agents) AGENT_SELECTION="$2"; AGENTS_EXPLICIT=true ;;
        --codex-home) CODEX_HOME_OPTION="$2"; CODEX_HOME_EXPLICIT=true ;;
        --agent-baseline) AGENT_BASELINES+=("$2") ;;
      esac
      shift 2
      ;;
    --workload=*|--agents=*|--codex-home=*|--agent-baseline=*|--agent-skills=*|--agent-settings=*|--agent-plugins=*)
      option="${1%%=*}"; value="${1#*=}"
      shift; set -- "$option" "$value" "$@"
      ;;
    --http-capture)
      require_net_workflow_option "$1"
      require_value "$1" "${2:-}"
      [[ -z "$NET_HTTP_CAPTURE" ]] || die '--http-capture may be specified only once'
      case "$2" in none|mitmproxy|burp) ;; *) die '--http-capture must be none, mitmproxy, or burp' ;; esac
      NET_HTTP_CAPTURE="$2"
      shift 2
      ;;
    --http-capture=*)
      value="${1#*=}"; shift; set -- --http-capture "$value" "$@"
      ;;
    --detach) DETACH=true; PERSIST=true; shift ;;
    --http-inspection|--inspection-failure-mode)
      [[ "$NET_WORKFLOW" != true ]] || die 'Use --http-capture for network learning; runtime inspection options require an ordinary start.'
      require_value "$1" "${2:-}"
      if [[ "$1" == --http-inspection ]]; then INSPECTION_SELECTION+=(--provider "$2")
      else INSPECTION_SELECTION+=(--failure-mode "$2"); fi
      shift 2 ;;
    --http-inspection=*|--inspection-failure-mode=*)
      option="${1%%=*}"; value="${1#*=}"; shift; set -- "$option" "$value" "$@" ;;
    --no-review)
      [[ "$NET_WORKFLOW" == true && "$NET_COMMAND" == learn ]] || die '--no-review is supported only by net learn'
      NET_NO_REVIEW=true
      shift
      ;;
    -h|--help)
      if [[ "$COMMAND" == "auth-reset" || "$COMMAND" == "auth-otp" ]]; then
        auth_usage
      elif [[ "$NET_WORKFLOW" == "true" ]]; then
        net_usage
      else
        usage
      fi
      exit 0
      ;;
    -p|--profile)
      require_value "$1" "${2:-}"
      PROFILE_EXPLICIT="true"
      mark_net_launch_option "--profile"
      split_profiles "$2"
      shift 2
      ;;
    --profile=*)
      PROFILE_EXPLICIT="true"
      mark_net_launch_option "--profile"
      split_profiles "${1#--profile=}"
      shift
      ;;
    --profile-list)
      reject_net_option "--profile-list"
      PROFILE_LIST="true"
      shift
      ;;
    --resume)
      reject_net_option "--resume"
      RESUME_CODEX="true"
      shift
      ;;
    --shell)
      reject_net_option '--shell'
      SHELL_SESSION=true
      shift
      ;;
    --collab)
      COLLAB_CLI="true"
      COLLAB_EXPLICIT="true"
      mark_net_launch_option "--collab"
      shift
      ;;
    --no-collab)
      COLLAB_CLI="false"
      COLLAB_EXPLICIT="true"
      mark_net_launch_option "--no-collab"
      shift
      ;;
    --config)
      require_value "$1" "${2:-}"
      if [[ "$2" == -* ]]; then
        die "$1 requires a value"
      fi
      CONFIG_PATH="$2"
      CONFIG_EXPLICIT="true"
      mark_net_launch_option "--config"
      shift 2
      ;;
    --config=*)
      CONFIG_PATH="${1#--config=}"
      require_value "--config" "$CONFIG_PATH"
      CONFIG_EXPLICIT="true"
      mark_net_launch_option "--config"
      shift
      ;;
    --network)
      reject_net_option "--network"
      require_value "$1" "${2:-}"
      NETWORK="$2"
      shift 2
      ;;
    --network=*)
      reject_net_option "--network"
      NETWORK="${1#--network=}"
      shift
      ;;
    --tool-mode)
      [[ $# -ge 2 ]] || die '--tool-mode requires a value'
      TOOL_MODE="$2"; shift 2 ;;
    --tool-mode=*) TOOL_MODE="${1#*=}"; shift ;;
    --allow-mcp-tool)
      require_value "$1" "${2:-}"
      [[ "$2" =~ ^[A-Za-z0-9_.:-]+$ ]] || die "invalid MCP tool name: $2"
      ALLOWED_MCP_TOOLS+=("$2")
      shift 2
      ;;
    --allow-mcp-tool=*)
      value="${1#*=}"
      require_value "--allow-mcp-tool" "$value"
      [[ "$value" =~ ^[A-Za-z0-9_.:-]+$ ]] || die "invalid MCP tool name: $value"
      ALLOWED_MCP_TOOLS+=("$value")
      shift
      ;;
    --security-mode)
      SECURITY_MODE_EXPLICIT="true"
      reject_net_option "--security-mode"
      require_value "$1" "${2:-}"
      SECURITY_MODE="$(normalize_security_mode "$2")"
      shift 2
      ;;
    --security-mode=*)
      SECURITY_MODE_EXPLICIT="true"
      reject_net_option "--security-mode"
      SECURITY_MODE="$(normalize_security_mode "${1#--security-mode=}")"
      shift
      ;;
    --security-profile-dir)
      reject_net_option "--security-profile-dir"
      require_value "$1" "${2:-}"
      SECURITY_PROFILE_DIR="$2"
      shift 2
      ;;
    --security-profile-dir=*)
      reject_net_option "--security-profile-dir"
      SECURITY_PROFILE_DIR="${1#--security-profile-dir=}"
      if [[ -z "$SECURITY_PROFILE_DIR" ]]; then
        die "--security-profile-dir requires a value"
      fi
      shift
      ;;
    --service-profile-dir)
      reject_net_option "--service-profile-dir"
      require_value "$1" "${2:-}"
      SERVICE_PROFILE_DIR="$2"
      shift 2
      ;;
    --service-profile-dir=*)
      reject_net_option "--service-profile-dir"
      SERVICE_PROFILE_DIR="${1#*=}"
      require_value "--service-profile-dir" "$SERVICE_PROFILE_DIR"
      shift
      ;;
    --image)
      require_value "$1" "${2:-}"
      IMAGE="$2"
      IMAGE_EXPLICIT="true"
      mark_net_launch_option "--image"
      shift 2
      ;;
    --image=*)
      IMAGE="${1#--image=}"
      if [[ "$NET_WORKFLOW" == "true" ]]; then
        require_value "--image" "$IMAGE"
      fi
      IMAGE_EXPLICIT="true"
      mark_net_launch_option "--image"
      shift
      ;;
    --name)
      require_value "$1" "${2:-}"
      NAME="$2"
      NAME_EXPLICIT="true"
      mark_net_launch_option "--name"
      shift 2
      ;;
    --name=*)
      NAME="${1#--name=}"
      if [[ "$NET_WORKFLOW" == "true" ]]; then
        require_value "--name" "$NAME"
      fi
      NAME_EXPLICIT="true"
      mark_net_launch_option "--name"
      shift
      ;;
    --otp)
      require_value "$1" "${2:-}"
      OTP="$(trim "$2")"
      require_value "$1" "$OTP"
      OTP_EXPLICIT="true"
      shift 2
      ;;
    --otp=*)
      OTP="$(trim "${1#--otp=}")"
      require_value "--otp" "$OTP"
      OTP_EXPLICIT="true"
      shift
      ;;
    --application-launch)
      require_net_workflow_option "$1"
      require_value "$1" "${2:-}"
      [[ -z "$NET_APPLICATION_LAUNCH" ]] || die '--application-launch may be specified only once'
      NET_APPLICATION_LAUNCH="$2"
      mark_net_launch_option "$1"
      shift 2
      ;;
    --services|--service-image|--service-pair)
      require_net_workflow_option "$1"
      require_value "$1" "${2:-}"
      case "$1" in
        --services) [[ -z "$NET_SERVICES" ]] || die '--services may be specified only once'; NET_SERVICES="$2" ;;
        --service-image) [[ -z "$NET_SERVICE_IMAGE" ]] || die '--service-image may be specified only once'; NET_SERVICE_IMAGE="$2" ;;
        --service-pair) [[ -z "$NET_SERVICE_PAIR" ]] || die '--service-pair may be specified only once'; NET_SERVICE_PAIR="$2" ;;
      esac
      mark_net_launch_option "$1"
      shift 2
      ;;
    --net-input)
      require_net_workflow_option "$1"
      require_value "$1" "${2:-}"
      [[ -z "$NET_INPUT" ]] || die '--net-input may be specified only once'
      NET_INPUT="$2"
      mark_net_launch_option "$1"
      shift 2
      ;;
    --expected-net-input-digest)
      require_net_workflow_option "$1"
      require_value "$1" "${2:-}"
      [[ "$2" =~ ^sha256:[a-f0-9]{64}$ ]] || die '--expected-net-input-digest requires a sha256 digest'
      NET_EXPECTED_INPUT_DIGEST="$2"
      mark_net_launch_option "$1"
      shift 2
      ;;
    --expected-deployment)
      require_net_workflow_option "$1"
      require_value "$1" "${2:-}"
      [[ "$2" =~ ^sha256:[a-f0-9]{64}$ ]] || die '--expected-deployment requires a sha256 digest'
      NET_EXPECTED_DEPLOYMENT="$2"
      shift 2
      ;;
    --workdir)
      require_value "$1" "${2:-}"
      WORKDIR="$(resolve_workdir "$2")"
      shift 2
      ;;
    --workdir=*)
      WORKDIR="$(resolve_workdir "${1#--workdir=}")"
      shift
      ;;
    --resolver)
      require_net_workflow_option "$1"
      require_value "$1" "${2:-}"
      NET_RESOLVERS+=("$2")
      mark_net_launch_option "--resolver"
      shift 2
      ;;
    --resolver=*)
      require_net_workflow_option "--resolver"
      RESOLVER_VALUE="${1#--resolver=}"
      require_value "--resolver" "$RESOLVER_VALUE"
      NET_RESOLVERS+=("$RESOLVER_VALUE")
      mark_net_launch_option "--resolver"
      shift
      ;;
    --start-app)
      START_APP="true"
      START_APP_EXPLICIT="true"
      mark_net_launch_option "--start-app"
      shift
      ;;
    --no-start-app)
      START_APP="false"
      START_APP_EXPLICIT="true"
      mark_net_launch_option "--no-start-app"
      shift
      ;;
    --publish|-P)
      reject_net_option "--publish"
      require_value "$1" "${2:-}"
      PUBLISHES+=("$2")
      shift 2
      ;;
    --publish=*)
      reject_net_option "--publish"
      PUBLISHES+=("${1#--publish=}")
      shift
      ;;
    --persist)
      reject_net_option "--persist"
      PERSIST="true"
      shift
      ;;
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    --secure)
      if [[ "$COMMAND" != "auth-reset" && "$COMMAND" != "auth-otp" ]]; then
        die '--secure is available only for auth operator commands'
      fi
      AUTH_GUARD_MODE="true"
      shift
      ;;
    --duration)
      require_net_workflow_option "$1"
      require_value "$1" "${2:-}"
      if [[ "$NET_DURATION_SEEN" == "true" ]]; then
        die "--duration may be specified only once"
      fi
      NET_DURATION="$2"
      NET_DURATION_SEEN="true"
      validate_net_duration "$NET_DURATION"
      shift 2
      ;;
    --duration=*)
      require_net_workflow_option "--duration"
      if [[ "$NET_DURATION_SEEN" == "true" ]]; then
        die "--duration may be specified only once"
      fi
      NET_DURATION="${1#--duration=}"
      NET_DURATION_SEEN="true"
      validate_net_duration "$NET_DURATION"
      shift
      ;;
    --noauth)
      HTTP_AUTH_ENABLED="false"
      NOAUTH_CLI="true"
      shift
      ;;
    --no-oauth)
      NO_OAUTH_CLI="true"
      shift
      ;;
    --no-otp-auth)
      NO_OTP_AUTH_CLI="true"
      shift
      ;;
    --no-otp)
      NO_OTP_CLI="true"
      shift
      ;;
    --revision)
      require_net_workflow_option "$1"
      require_value "$1" "${2:-}"
      NET_REVISION="$2"
      shift 2
      ;;
    --revision=*)
      require_net_workflow_option "--revision"
      NET_REVISION="${1#--revision=}"
      require_value "--revision" "$NET_REVISION"
      shift
      ;;
    --reviewer)
      require_net_workflow_option "$1"
      require_value "$1" "${2:-}"
      NET_REVIEWER="$2"
      shift 2
      ;;
    --reviewer=*)
      require_net_workflow_option "--reviewer"
      NET_REVIEWER="${1#--reviewer=}"
      require_value "--reviewer" "$NET_REVIEWER"
      shift
      ;;
    --yes)
      require_net_workflow_option "$1"
      NET_YES="true"
      shift
      ;;
    --json)
      require_net_workflow_option "$1"
      NET_JSON="true"
      shift
      ;;
    --repair)
      require_net_workflow_option "$1"
      NET_REPAIR="true"
      shift
      ;;
    *)
      report_launch_failure "unknown argument: $1. Run nosh --help for the supported arguments."
      if [[ "$NET_WORKFLOW" == "true" ]]; then
        net_usage >&2
      else
        usage >&2
      fi
      exit 1
      ;;
  esac
done

SECURITY_MODE="$(normalize_security_mode "$SECURITY_MODE")"
if [[ "$SHELL_SESSION" == true ]]; then
  [[ "$RESUME_CODEX" != true ]] || die '--shell cannot be combined with --resume'
  [[ "$WORKLOAD" == dev && ( "$COMMAND" == start || "$COMMAND" == attach ) ]] || die '--shell requires DEV start or attach'
  [[ "$SECURITY_MODE" == legacy ]] || die 'Use nosh setup start dev --shell for managed workloads'
fi
if [[ "$RESUME_CODEX" == "true" ]]; then
  [[ "$COMMAND" == "start" || "$COMMAND" == "attach" ]] || die "--resume is supported only with start or attach"
  [[ "$SECURITY_MODE" == "legacy" ]] || die "--resume is supported only in legacy mode"
  [[ "$COLLAB_CLI" != "false" ]] || die "--resume cannot be combined with --no-collab"
  COLLAB_CLI="true"
  COLLAB_EXPLICIT="true"
  START_APP="true"
fi
WORKDIR="$(resolve_workdir "$WORKDIR")"
if [[ -n "$TOOL_MODE" ]]; then
  [[ "$TOOL_MODE" == read-only || "$TOOL_MODE" == implementation ]] || die 'invalid --tool-mode'
  [[ "$WORKLOAD" == dev ]] || die '--tool-mode requires --workload dev'
  TOOL_POLICY_ARGS=(--tool-mode "$TOOL_MODE")
fi
if [[ "$AGENT_RESOURCE_POLICY" == true ]]; then
  [[ "$WORKLOAD" == dev ]] && agent_selected codex || die 'agent resource controls require the Codex dev workload'
  for access_mode in "$AGENT_SKILLS" "$AGENT_SETTINGS" "$AGENT_PLUGINS"; do
    case "$access_mode" in ro|rw) ;; *) die 'agent resource access must be ro or rw' ;; esac
  done
fi
# Re-enter running project containers before offering new-launch policy choices
# or loading configuration that only applies when creating a container.
case "$WORKLOAD" in dev|run) ;; *) die '--workload must be dev or run' ;; esac
case "$AGENT_SELECTION" in auto|none) ;; *)
  [[ "$AGENT_SELECTION" =~ ^(codex|claude|gemini|antigravity)(,(codex|claude|gemini|antigravity))*$ ]] || die 'invalid --agents selection'
  if [[ ",$AGENT_SELECTION," == *",gemini,"* && ",$AGENT_SELECTION," == *",antigravity,"* ]]; then
    die 'Gemini and Antigravity state overlap; select only one state mount'
  fi
  IFS=',' read -r -a selected_agents <<< "$AGENT_SELECTION"
  for agent in "${selected_agents[@]}"; do
    case "$agent" in codex|claude|gemini|antigravity) ;; *) die 'invalid --agents selection' ;; esac
  done ;;
esac
if [[ "$WORKLOAD" != dev && "$CODEX_HOME_EXPLICIT" == true ]]; then
  die '--codex-home requires --workload dev'
fi
if [[ "$WORKLOAD" != dev && "$AGENTS_EXPLICIT" == true && "$AGENT_SELECTION" != none ]]; then
  die '--agents requires --workload dev'
fi
if ((${#AGENT_BASELINES[@]})) && [[ "$NET_WORKFLOW" != true || "$NET_COMMAND" != learn || "$WORKLOAD" != dev ]]; then
  die '--agent-baseline is supported only by net learn --workload dev'
fi
if [[ "$WORKLOAD" == run ]]; then
  [[ "$COLLAB_EXPLICIT" != true || "$COLLAB_CLI" != true ]] || die 'Collab requires the dev workload'
  COLLAB_CLI=false; COLLAB_EXPLICIT=true
  for profile in "${PROFILES[@]}"; do
    case "$profile" in codex|claude|claud|gemini|agents|antigravity) die 'agent profiles require the dev workload' ;; esac
  done
fi
if [[ "$COMMAND" == "start" && "$NET_WORKFLOW" == "false" \
  && "$SECURITY_MODE" == "legacy" && "$PROFILE_LIST" == "false" \
  && "$DRY_RUN" == "false" ]]; then
  existing_name="${NAME:-$(sanitize_name_part "$(basename "$WORKDIR")")}"
  if container_running "$existing_name"; then
    assert_container_workload "$existing_name"
    NAME="$existing_name"
    COMMAND="attach"
  fi
fi
offer_saved_network_policy
if [[ "$NET_WORKFLOW" == "true" && ${#INSPECTION_SELECTION[@]} -gt 0 ]]; then
  die 'Use --http-capture for network learning; runtime inspection options require an ordinary start.'
fi
if [[ "$NET_WORKFLOW" == "true" ]]; then
  WORKDIR="$(cd -P "$WORKDIR" && pwd)"
fi
if [[ "$COMMAND" == "auth-reset" || "$COMMAND" == "auth-otp" ]]; then
  if [[ "$SECURITY_MODE" != "legacy" ]]; then
    die 'auth operator commands do not accept a Guard security mode'
  fi
  if [[ "$AUTH_GUARD_MODE" == "true" ]]; then
    if [[ "$COMMAND" != "auth-reset" ]]; then
      die '--secure is available only for auth reset; Guard OTPs are minted through the mTLS gateway'
    fi
    run_guard_auth_reset
    exit $?
  fi
  if [[ "$COMMAND" == "auth-reset" ]]; then
    run_auth_reset
  else
    run_auth_otp
  fi
  exit $?
fi
finalize_auth_mode
if (( ${#ALLOWED_MCP_TOOLS[@]} )); then
  [[ "$COMMAND" == start || "$COMMAND" == recreate ]] \
    || die '--allow-mcp-tool is supported only by start and recreate'
  [[ "$SECURITY_MODE" == legacy ]] \
    || die '--allow-mcp-tool testing currently requires --security-mode legacy'
  [[ "$NET_WORKFLOW" == false ]] \
    || die '--allow-mcp-tool is not supported by the network workflow'
fi
if [[ "$PROFILE_LIST" == "true" ]]; then
  list_profiles
  exit 0
fi
if [[ "$NET_WORKFLOW" == "true" ]]; then
  validate_net_options
  if [[ -n "$NET_APPLICATION_LAUNCH" ]]; then
    if [[ "$CONFIG_EXPLICIT" == true || ( "$COLLAB_EXPLICIT" == true && "$COLLAB_CLI" == true ) || "$PROFILE_EXPLICIT" == true || "$START_APP_EXPLICIT" == true ]]; then
      die '--application-launch cannot combine legacy config, profile, collab, or start-app overrides'
    fi
    # Application workloads use their image configuration. Host/user Notty
    # defaults must not add services, role profiles, or config-file authority.
    CONFIG_PATH=''
    COLLAB_ENABLED=false
    START_APP=false
  else
    case "$NET_COMMAND" in
    learn)
      resolve_runtime_config
      ensure_collab_profile
      resolve_start_app_mode
      ;;
    audit|enforce)
      if [[ "$COLLAB_EXPLICIT" == "true" ]]; then
        COLLAB_ENABLED="$COLLAB_CLI"
        ensure_collab_profile
      fi
      ;;
    esac
  fi
  delegate_net_to_nosh_guard
  exit $?
fi
if [[ "$COMMAND" == "set-login-password" && "$SECURITY_MODE" != "legacy" ]]; then
  die 'set-login-password is available only for legacy Nosh containers; guarded runners do not accept container login passwords'
fi
if [[ -n "$SERVICE_PROFILE_DIR" && "$SECURITY_MODE" != "audit" ]]; then
  die '--service-profile-dir requires --security-mode audit'
fi
if [[ "$COMMAND" == "start" || "$COMMAND" == "recreate" ]]; then
  case "$SECURITY_MODE" in
    audit|enforce)
      if [[ -z "$SECURITY_PROFILE_DIR" ]]; then
        die "--security-mode $SECURITY_MODE requires --security-profile-dir"
      fi
      ;;
  esac
fi
case "$COMMAND" in
  start|recreate)
    resolve_runtime_config
    ensure_collab_profile
    ;;
esac
if [[ -z "$NAME" ]]; then
  NAME="$(sanitize_name_part "$(basename "$WORKDIR")")"
fi
if [[ "$COMMAND" == start || "$COMMAND" == attach || "$COMMAND" == recreate ]]; then
  INSPECTION_SELECTION+=(--workdir "$WORKDIR" --phase "$WORKLOAD")
  inspection_resolution="$(python3 -I -S "$REPO_ROOT/scripts/nosh-inspection.py" resolve "${INSPECTION_SELECTION[@]}")" || exit $?
  if [[ -n "$inspection_resolution" ]]; then
    INSPECTION_FINGERPRINT="${inspection_resolution%%$'\n'*}"
    INSPECTION_CONFIG="${inspection_resolution#*$'\n'}"
    INSPECTION_ARGS+=(--inspection-json "$INSPECTION_CONFIG")
    [[ "$SECURITY_MODE" == legacy ]] || die 'Runtime HTTP inspection requires an ordinary DEV/RUN start; use the profiling HTTPS option for learning.'
  fi
elif (( ${#INSPECTION_SELECTION[@]} )); then
  die 'HTTP inspection overrides require a DEV/RUN start, attach or recreate'
fi
if [[ "$SECURITY_MODE" != "legacy" ]]; then
  delegate_to_nosh_guard
  exit $?
fi
if [[ "$WORKLOAD" == dev && "$RESUME_CODEX" != true && "$DETACH" != true && ( "$COMMAND" == start || "$COMMAND" == attach || "$COMMAND" == recreate ) ]]; then
  default_session_args=(--default-json --workdir "$WORKDIR")
  [[ "$SHELL_SESSION" != true ]] || default_session_args+=(--shell)
  default_session_json="$(python3 -I -S "$SCRIPT_DIR/nosh-dev-session.py" "${default_session_args[@]}")" || exit $?
  mapfile -d '' -t DEFAULT_DEV_COMMAND < <(python3 -I -S -c \
    'import json,sys; sys.stdout.buffer.write(b"".join(s.encode()+b"\0" for s in json.loads(sys.argv[1])))' "$default_session_json")
fi
if [[ "$COMMAND" != "set-login-password" ]]; then
  if [[ "$OTP_ENABLED" == "true" && -z "$OTP" ]]; then
    OTP="$(make_otp)"
  fi
  if [[ "$HTTP_AUTH_ENABLED" == "true" && -z "$HTTP_AUTH_PASSWORD" ]]; then
    HTTP_AUTH_PASSWORD="$(make_basic_auth_password)"
  fi
fi
case "$COMMAND" in
  start)
    start_container
    ;;
  attach)
    attach_container
    ;;
  stop)
    if [[ "$DRY_RUN" != true ]] && is_paired_container; then
      python3 -I -S "$REPO_ROOT/scripts/nosh-pair.py" stop --name "$NAME" --workdir "$WORKDIR"
    elif [[ "$DRY_RUN" == "true" ]] || container_exists "$NAME"; then
      docker_cmd stop --time 20 "$NAME"
    else
      printf 'Container does not exist: %s\n' "$NAME"
    fi
    ;;
  rm)
    remove_container
    ;;
  recreate)
    ensure_local_image "$IMAGE" || exit $?
    remove_container
    start_container
    ;;
  set-login-password)
    set_container_login_password
    ;;
esac
