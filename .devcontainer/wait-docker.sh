#!/usr/bin/env bash
set -euo pipefail
# A running devcontainer is not evidence that Docker-in-Docker is ready.
deadline=$((SECONDS + ${1:-90}))
while true; do
  if timeout 4 docker --host unix:///var/run/docker.sock info >/dev/null 2>&1; then
    exit 0
  fi
  if (( SECONDS >= deadline )); then
    echo "[start-agent] FATAL: Docker daemon did not become ready" >&2
    exit 1
  fi
  sleep 2
done
