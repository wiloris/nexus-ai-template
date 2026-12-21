#!/usr/bin/env bash
set -uo pipefail

export NEXUS_AGENT_PORT="${NEXUS_AGENT_PORT:-7788}"
export NEXUS_PREVIEW_PORT="${NEXUS_PREVIEW_PORT:-3000}"
export NEXUS_GATEWAY_URL="${NEXUS_GATEWAY_URL:-https://nexus-auth-gateway.nexus-auth-gateway.workers.dev}"
export NEXUS_RELAY_WS_URL="${NEXUS_RELAY_WS_URL:-ws://136-119-122-172.sslip.io}"

# Kill any legacy cloudflared or previous watchdog
pkill -f "cloudflared tunnel" >/dev/null 2>&1 || true

# Start Nexus Codespace agent + built-in Reverse-WS tunnel inside a self-healing watchdog
if ! pgrep -f "agent/codespace/server.mjs" >/dev/null 2>&1; then
  setsid nohup bash -c 'while true; do node agent/codespace/server.mjs >>/tmp/nexus-agent.log 2>&1; sleep 2; done' </dev/null >/dev/null 2>&1 &
fi

# Give the reverse WebSocket 2 seconds to connect to our 24/7 GCP relay
sleep 2
exit 0
