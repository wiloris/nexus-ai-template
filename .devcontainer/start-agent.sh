#!/usr/bin/env bash
set -uo pipefail

AGENT_PORT="${NEXUS_AGENT_PORT:-7788}"
PREVIEW_PORT="${NEXUS_PREVIEW_PORT:-3000}"
GATEWAY_URL="${NEXUS_GATEWAY_URL:-https://nexus-auth-gateway.nexus-auth-gateway.workers.dev}"

# 1. Start Nexus Codespace agent detached so it survives postStartCommand exit
if ! pgrep -f "agent/codespace/server.mjs" >/dev/null 2>&1; then
  setsid nohup node agent/codespace/server.mjs </dev/null >/tmp/nexus-agent.log 2>&1 &
fi

# 2. Ensure cloudflared static binary is installed
CLOUDFLARED="/tmp/cloudflared"
if command -v cloudflared >/dev/null 2>&1; then
  CLOUDFLARED="$(command -v cloudflared)"
elif [ ! -x "$CLOUDFLARED" ]; then
  curl -fsSL "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64" -o "$CLOUDFLARED" || true
  chmod +x "$CLOUDFLARED" 2>/dev/null || true
fi

if [ ! -x "$CLOUDFLARED" ]; then
  echo "[start-agent] cloudflared unavailable" >> /tmp/nexus-tunnel-register.log
  exit 0
fi

# 3. Start Cloudflare Quick Tunnels detached (7788 for agent API, 3000 for demo preview)
pkill -f "cloudflared tunnel --no-autoupdate" >/dev/null 2>&1 || true
rm -f /tmp/cf-agent.log /tmp/cf-preview.log
setsid nohup "$CLOUDFLARED" tunnel --no-autoupdate --url "http://127.0.0.1:${AGENT_PORT}" </dev/null >/tmp/cf-agent.log 2>&1 &
setsid nohup "$CLOUDFLARED" tunnel --no-autoupdate --url "http://127.0.0.1:${PREVIEW_PORT}" </dev/null >/tmp/cf-preview.log 2>&1 &

# 4. Synchronously wait up to 25s for both trycloudflare URLs and register before postStartCommand exits
AGENT_URL=""
PREVIEW_URL=""
for _ in $(seq 1 25); do
  [ -z "$AGENT_URL" ] && AGENT_URL=$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' /tmp/cf-agent.log 2>/dev/null | head -n 1 || true)
  [ -z "$PREVIEW_URL" ] && PREVIEW_URL=$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' /tmp/cf-preview.log 2>/dev/null | head -n 1 || true)
  if [ -n "$AGENT_URL" ] && [ -n "$PREVIEW_URL" ]; then
    break
  fi
  sleep 1
done

if [ -n "$AGENT_URL" ] && [ -n "${CODESPACE_NAME:-}" ] && [ -n "${GITHUB_TOKEN:-}" ]; then
  PAYLOAD=$(node -e 'console.log(JSON.stringify({codespaceName:process.argv[1],agentUrl:process.argv[2],previewUrl:process.argv[3]||null,githubUser:process.argv[4]||null,githubRepo:process.argv[5]||null}))' \
    "$CODESPACE_NAME" "$AGENT_URL" "$PREVIEW_URL" "${GITHUB_USER:-}" "${GITHUB_REPOSITORY:-}")
  for attempt in 1 2 3; do
    if curl -fsS -X PUT "${GATEWAY_URL%/}/v1/codespaces/tunnel" \
      -H "Authorization: Bearer ${GITHUB_TOKEN}" \
      -H "Content-Type: application/json" \
      -d "$PAYLOAD" >>/tmp/nexus-tunnel-register.log 2>&1; then
      echo "" >>/tmp/nexus-tunnel-register.log
      break
    fi
    sleep 2
  done
else
  echo "[start-agent] missing AGENT_URL=$AGENT_URL CODESPACE_NAME=${CODESPACE_NAME:-} TOKEN=${GITHUB_TOKEN:+set}" >> /tmp/nexus-tunnel-register.log
fi

exit 0
