#!/usr/bin/env bash
set -euo pipefail

AGENT_PORT="${NEXUS_AGENT_PORT:-7788}"
PREVIEW_PORT="${NEXUS_PREVIEW_PORT:-3000}"
GATEWAY_URL="${NEXUS_GATEWAY_URL:-https://nexus-auth-gateway.nexus-auth-gateway.workers.dev}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AGENT_DIR="${REPO_ROOT}/agent/codespace"
# Per-machine, non-secret QA configuration survives a Codespace stop/start.
# Parse data rather than source executable shell; never enable on another machine.
QA_CONFIG="${REPO_ROOT}/.git/nexus-controller/live-browser-qa.json"
if [ -f "$QA_CONFIG" ]; then
  QA_ORIGIN="$(node -e 'const fs=require("node:fs"),c=JSON.parse(fs.readFileSync(process.argv[1],"utf8"));const n=process.env.CODESPACE_NAME||process.env.NEXUS_CODESPACE_NAME;if(!n||c.codespaceName!==n||c.requireLiveViewer!==true)process.exit(1);const u=new URL(c.viewerOrigin);if(u.protocol!=="https:"||u.origin!==c.viewerOrigin||!u.hostname.endsWith(".workers.dev")||!u.hostname.startsWith("nexus-qa-"))process.exit(1);console.log(u.origin)' "$QA_CONFIG")" || { echo "[start-agent] FATAL: invalid live browser QA configuration" >&2; exit 1; }
  export NEXUS_LINUX_BROWSER_QA=1 NEXUS_BROWSER_DYNAMIC_NAVIGATION_QA=1 NEXUS_BROWSER_SECURE_AUTH_QA=1 NEXUS_BROWSER_LIVE_QA=1
  export NEXUS_BROWSER_VIEWER_ORIGIN="$QA_ORIGIN"
  if node -e 'const fs=require("node:fs"),c=JSON.parse(fs.readFileSync(process.argv[1],"utf8"));process.exit(c.nativeProfile===true?0:1)' "$QA_CONFIG"; then
    export NEXUS_BROWSER_NATIVE_PROFILE_QA=1
    if ! command -v age >/dev/null || ! command -v age-keygen >/dev/null; then
      sudo -n apt-get update >>/tmp/nexus-agent-bootstrap.log 2>&1 && sudo -n apt-get install -y --no-install-recommends age >>/tmp/nexus-agent-bootstrap.log 2>&1 || { echo "[start-agent] FATAL: native profile encryption unavailable" >&2; exit 1; }
    fi
    command -v flock >/dev/null && python3 -c 'import tarfile; assert hasattr(tarfile,"data_filter")' || { echo "[start-agent] FATAL: native profile storage prerequisites missing" >&2; exit 1; }
  else
    export NEXUS_BROWSER_NATIVE_PROFILE_QA=0
  fi
else
  # The published release image belongs to the standard template. A transient
  # gateway outage during postStart must not permanently omit the browser.
  # The gateway still independently controls authorization and route readiness.
  PRODUCT_ORIGIN="$(node -e 'try{const u=new URL(process.argv[1]);if(u.protocol==="https:"&&u.origin===process.argv[1])console.log(u.origin)}catch{}' "$GATEWAY_URL")"
  BROWSER_IMAGE_LOCK="${AGENT_DIR}/browser-runtime/image.lock"
  if [ "$PRODUCT_ORIGIN" = "https://nexus-auth-gateway.nexus-auth-gateway.workers.dev" ] && [ -f "$BROWSER_IMAGE_LOCK" ]; then
    export NEXUS_BROWSER_PRODUCT_MODE=1
    export NEXUS_LINUX_BROWSER_QA=1 NEXUS_BROWSER_DYNAMIC_NAVIGATION_QA=1 NEXUS_BROWSER_SECURE_AUTH_QA=1 NEXUS_BROWSER_LIVE_QA=1
    export NEXUS_BROWSER_VIEWER_ORIGIN="$PRODUCT_ORIGIN"
    # Use the same encrypted profile mechanism as the existing live browser.
    if ! command -v age >/dev/null || ! command -v age-keygen >/dev/null; then
      sudo -n apt-get update >>/tmp/nexus-agent-bootstrap.log 2>&1 && sudo -n apt-get install -y --no-install-recommends age >>/tmp/nexus-agent-bootstrap.log 2>&1 || true
    fi
    if command -v age >/dev/null && command -v age-keygen >/dev/null && command -v flock >/dev/null && python3 -c 'import tarfile; assert hasattr(tarfile,"data_filter")'; then
      export NEXUS_BROWSER_NATIVE_PROFILE_QA=1
    else
      # Do not silently turn a failed protected browser into an imitation.
      export NEXUS_LINUX_BROWSER_QA=0 NEXUS_BROWSER_DYNAMIC_NAVIGATION_QA=0 NEXUS_BROWSER_SECURE_AUTH_QA=0 NEXUS_BROWSER_LIVE_QA=0 NEXUS_BROWSER_NATIVE_PROFILE_QA=0
      echo "[start-agent] browser profile prerequisites unavailable; code agent remains available" >&2
    fi
  fi
fi
# Concurrent postStart invocations may not race dependency installation or port binding.
exec 9>/tmp/nexus-agent-bootstrap.lock
flock -w 120 9 || { echo "[start-agent] FATAL: bootstrap already busy" >&2; exit 1; }

# Only the pinned V2 server is a production executor. The old SDK and CLI are
# dev-only fixtures, and are deliberately absent from a runtime install.
export NEXUS_OPENCODE_ENGINE="${NEXUS_OPENCODE_ENGINE:-2.6.7}"
export NEXUS_OPENCODE_TRANSPORT="${NEXUS_OPENCODE_TRANSPORT:-server}"
export NEXUS_AGENT_TRANSPORT="${NEXUS_AGENT_TRANSPORT:-github_private_port}"
export NEXUS_REQUIRE_OS_SANDBOX="${NEXUS_REQUIRE_OS_SANDBOX:-1}"
export NEXUS_OS_SANDBOX="${NEXUS_OS_SANDBOX:-docker}"
export NEXUS_GATEWAY_URL="$GATEWAY_URL"
# The personal endpoint is an account-scoped route, not a shared-AI fallback.
# Isolated test deployments may override this with their personal QA gateway.
export NEXUS_PERSONAL_CF_GATEWAY_URL="${NEXUS_PERSONAL_CF_GATEWAY_URL:-$GATEWAY_URL}"
if [ "$NEXUS_OPENCODE_ENGINE" != "2.6.7" ] || [ "$NEXUS_OPENCODE_TRANSPORT" != "server" ] || [ "$NEXUS_AGENT_TRANSPORT" != "github_private_port" ] || [ "$NEXUS_REQUIRE_OS_SANDBOX" != "1" ] || [ "$NEXUS_OS_SANDBOX" != "docker" ]; then
  echo "[start-agent] FATAL: requires pinned OpenCode V2, Docker isolation, and GitHub private ports" >&2
  exit 1
fi
if [ ! -d "${AGENT_DIR}/node_modules/ws" ] || [ ! -d "${AGENT_DIR}/node_modules/yaml" ] || [ ! -d "${AGENT_DIR}/node_modules/@modelcontextprotocol/sdk" ] || [ -d "${AGENT_DIR}/node_modules/@opencode-ai/sdk" ] || [ -d "${AGENT_DIR}/node_modules/opencode-ai" ]; then
  npm --prefix "${AGENT_DIR}" ci --omit=dev --ignore-scripts --no-audit --no-fund >>/tmp/nexus-agent-bootstrap.log 2>&1
fi
V2_DIR="${AGENT_DIR}/v2-runtime"
if [ ! -x "${V2_DIR}/node_modules/@opencode/cli-linux-x64/bin/opencode" ] || [ ! -d "${V2_DIR}/node_modules/@opencode/client" ]; then
  npm --prefix "${V2_DIR}" ci --ignore-scripts --no-audit --no-fund >>/tmp/nexus-agent-bootstrap.log 2>&1
fi
node --input-type=module -e 'await import(process.argv[1])' "${V2_DIR}/runtime.mjs" >>/tmp/nexus-agent-bootstrap.log 2>&1
# The main process independently verifies the package versions and chooses the
# isolated V2 binary. Never select a binary from PATH or a remote server URL.

if [ "${NEXUS_OS_SANDBOX:-bwrap}" = "docker" ]; then
  # The controller is trusted and owns Docker. Never mount this repository root,
  # its .git credentials, or the controller journal into the untrusted child.
  if [ "${NEXUS_REQUIRE_OS_SANDBOX}" != "1" ] || ! command -v docker >/dev/null 2>&1; then
    echo "[start-agent] FATAL: Docker isolation unavailable" >&2
    exit 1
  fi
  bash "${REPO_ROOT}/.devcontainer/wait-docker.sh" 90 >>/tmp/nexus-agent-bootstrap.log 2>&1
  export NEXUS_PROJECT_WORKSPACE="${REPO_ROOT}/project"
  export NEXUS_CONTROLLER_STATE_DIR="${REPO_ROOT}/.git/nexus-controller"
  test -d "${REPO_ROOT}/.git" && test ! -L "${REPO_ROOT}/.git" && test ! -L "${NEXUS_PROJECT_WORKSPACE}" && test ! -L "${NEXUS_CONTROLLER_STATE_DIR}"
  mkdir -p "${NEXUS_PROJECT_WORKSPACE}" "${NEXUS_CONTROLLER_STATE_DIR}"
  chmod 700 "${NEXUS_CONTROLLER_STATE_DIR}"
  # Dynamic import of the exact reviewed immutable image constant.
  DOCKER_IMAGE="$(node --input-type=module -e 'const {DOCKER_IMAGE}=await import(process.argv[1]); console.log(DOCKER_IMAGE)' "${AGENT_DIR}/docker-sandbox.mjs")"
  if ! docker --host unix:///var/run/docker.sock image inspect "${DOCKER_IMAGE}" >/dev/null 2>&1; then
    timeout 180 docker --host unix:///var/run/docker.sock pull "${DOCKER_IMAGE}" >>/tmp/nexus-agent-bootstrap.log 2>&1
  fi
fi

# Optional acceptance browser image: build only on an explicitly enabled QA stand.
# No mounts from the actual project and no changes to the task sandbox policy.
if [ "${NEXUS_LINUX_BROWSER_QA:-0}" = "1" ]; then
  if [ "${NEXUS_OS_SANDBOX:-bwrap}" != "docker" ]; then
    export NEXUS_LINUX_BROWSER_QA=0
  elif [ "${NEXUS_BROWSER_PRODUCT_MODE:-0}" = "1" ] && [ "${NEXUS_BROWSER_LIVE_QA:-0}" = "1" ]; then
    # The standard product always requires the live Kasm image, built below.
    # A legacy headless-image download must not disable that independent runtime.
    :
  elif ! docker --host unix:///var/run/docker.sock image inspect nexus-playwright-mcp:0.0.88 >/dev/null 2>&1; then
    # The current devcontainer deliberately omits buildx. Use the supported
    # existing builder in that case; this does not change runtime isolation.
    if docker --host unix:///var/run/docker.sock buildx version >/dev/null 2>&1; then
      NEXUS_DOCKER_BUILDKIT=1
    else
      NEXUS_DOCKER_BUILDKIT=0
    fi
    if ! DOCKER_BUILDKIT="$NEXUS_DOCKER_BUILDKIT" timeout 600 docker --host unix:///var/run/docker.sock build -t nexus-playwright-mcp:0.0.88 "${AGENT_DIR}/browser-runtime" >>/tmp/nexus-agent-bootstrap.log 2>&1; then
      echo "[start-agent] browser image build failed; browser QA disabled" >>/tmp/nexus-agent-bootstrap.log
      export NEXUS_LINUX_BROWSER_QA=0
    fi
  fi
fi

# An explicitly requested live viewer must never silently use the legacy image.
if [ "${NEXUS_BROWSER_LIVE_QA:-0}" = "1" ]; then
  if [ "${NEXUS_LINUX_BROWSER_QA:-0}" != "1" ] || [ "${NEXUS_BROWSER_DYNAMIC_NAVIGATION_QA:-0}" != "1" ] || [ -z "${NEXUS_BROWSER_VIEWER_ORIGIN:-}" ]; then
    if [ "${NEXUS_BROWSER_PRODUCT_MODE:-0}" = "1" ]; then
      export NEXUS_LINUX_BROWSER_QA=0 NEXUS_BROWSER_LIVE_QA=0 NEXUS_BROWSER_NATIVE_PROFILE_QA=0
      echo "[start-agent] browser prerequisites unavailable; code agent remains available" >&2
    else
      echo "[start-agent] FATAL: live browser prerequisites missing" >&2; exit 1
    fi
  fi
fi
if [ "${NEXUS_BROWSER_LIVE_QA:-0}" = "1" ]; then
  LIVE_IMAGE="$(node --input-type=module -e 'const {KASM_QA_BROWSER_IMAGE}=await import(process.argv[1]);console.log(KASM_QA_BROWSER_IMAGE)' "${AGENT_DIR}/linux-browser.mjs")"
  if [ "${NEXUS_BROWSER_PRODUCT_MODE:-0}" = "1" ]; then
    # Always bind the local runtime tag to the approved digest, not a stale tag.
    RELEASE_IMAGE="$(cat "$BROWSER_IMAGE_LOCK")"
    if [[ ! "$RELEASE_IMAGE" =~ ^ghcr\.io/wiloris/nexus-ai-sandbox@sha256:[a-f0-9]{64}$ ]] ||
       { ! docker --host unix:///var/run/docker.sock image inspect "$RELEASE_IMAGE" >/dev/null 2>&1 && ! timeout 180 docker --host unix:///var/run/docker.sock pull "$RELEASE_IMAGE" >>/tmp/nexus-agent-bootstrap.log 2>&1; } ||
       ! docker --host unix:///var/run/docker.sock tag "$RELEASE_IMAGE" "$LIVE_IMAGE" >>/tmp/nexus-agent-bootstrap.log 2>&1; then
      export NEXUS_LINUX_BROWSER_QA=0 NEXUS_BROWSER_LIVE_QA=0 NEXUS_BROWSER_NATIVE_PROFILE_QA=0
      echo "[start-agent] verified browser image unavailable; code agent remains available" >&2
    fi
  elif ! docker --host unix:///var/run/docker.sock image inspect "$LIVE_IMAGE" >/dev/null 2>&1; then
    if docker --host unix:///var/run/docker.sock buildx version >/dev/null 2>&1; then NEXUS_DOCKER_BUILDKIT=1; else NEXUS_DOCKER_BUILDKIT=0; fi
    if ! DOCKER_BUILDKIT="$NEXUS_DOCKER_BUILDKIT" timeout 600 docker --host unix:///var/run/docker.sock build -f "${AGENT_DIR}/browser-runtime/Dockerfile.live" -t "$LIVE_IMAGE" "${AGENT_DIR}/browser-runtime" >>/tmp/nexus-agent-bootstrap.log 2>&1; then
      if [ "${NEXUS_BROWSER_PRODUCT_MODE:-0}" = "1" ]; then
        export NEXUS_LINUX_BROWSER_QA=0 NEXUS_BROWSER_LIVE_QA=0 NEXUS_BROWSER_NATIVE_PROFILE_QA=0
        echo "[start-agent] browser image unavailable; code agent remains available" >&2
      else
        echo "[start-agent] FATAL: live browser image build failed" >&2; exit 1
      fi
    fi
  fi
  if [ "${NEXUS_BROWSER_NATIVE_PROFILE_QA:-0}" = "1" ]; then
    test "$(docker --host unix:///var/run/docker.sock image inspect "$LIVE_IMAGE" --format '{{json .Config.Entrypoint}}')" = '["node","/runtime/bridge.mjs","/usr/bin/google-chrome-stable"]' || { echo "[start-agent] FATAL: native profile requires reviewed Stable Chrome image" >&2; exit 1; }
  fi
fi

# 1. Start Nexus Codespace agent detached so it survives postStartCommand exit
if ! pgrep -f "agent/codespace/server.mjs" >/dev/null 2>&1; then
  setsid nohup node "${AGENT_DIR}/server.mjs" 9>&- </dev/null >/tmp/nexus-agent.log 2>&1 &
fi

# Require the exact engine and verified boundary; never reuse an old controller.
for _ in $(seq 1 25); do
  if curl -fsS --max-time 2 "http://127.0.0.1:${AGENT_PORT}/health" 2>/dev/null |
    node -e 'let s=""; process.stdin.on("data",c=>s+=c); process.stdin.on("end",()=>{try{const h=JSON.parse(s);process.exit(h.service==="nexus-codespace-agent"&&h.status==="ok"&&h.protocolVersion===2&&h.openCodeEngineVersion==="2.6.7"&&h.requireOsSandbox===true&&h.ready===true&&h.osSandbox?.mode==="docker"&&h.osSandbox?.boundaryVersion===1&&(process.env.NEXUS_BROWSER_LIVE_QA!=="1"||h.linuxBrowserLiveProtocol===1)&&(process.env.NEXUS_BROWSER_NATIVE_PROFILE_QA!=="1"||h.linuxBrowserNativeProfileProtocol===1)?0:1)}catch{process.exit(1)}})'; then
    echo "[start-agent] OpenCode V2 and Docker ready via GitHub private port" >> /tmp/nexus-agent-bootstrap.log
    exit 0
  fi
  sleep 1
done
echo "[start-agent] FATAL: V2 controller not ready; old controllers are not reused or forcibly stopped" >> /tmp/nexus-agent-bootstrap.log
exit 1
