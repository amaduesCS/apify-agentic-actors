#!/usr/bin/env bash
set -u
cd "$(dirname "$0")/.."
while true; do
  NODE_OPTIONS="--max-old-space-size=64 --max-semi-space-size=2" HOST=0.0.0.0 PORT="${PORT:-8840}" FREE_TIER_LIMIT_PER_HOUR="${FREE_TIER_LIMIT_PER_HOUR:-20}" /usr/bin/node "$(pwd)/gateway/server.mjs" >> "$(pwd)/gateway/app.log" 2>&1
  sleep 2
done
