#!/usr/bin/env bash
# Wait until ledger-api reports UP on localhost. The runtime image has no curl or wget
# (smaller attack surface), so the check runs from the host instead of a container healthcheck.
set -euo pipefail

url="${1:-http://127.0.0.1:8080/actuator/health}"
timeout="${2:-120}"

for ((i = 0; i < timeout; i++)); do
    if curl -fsS "$url" 2>/dev/null | grep -q '"status":"UP"'; then
        echo "ledger-api is UP after ${i}s ($url)"
        exit 0
    fi
    sleep 1
done

echo "ledger-api did not become healthy within ${timeout}s. Last logs:" >&2
docker compose logs --tail 40 ledger-api >&2 || true
exit 1
