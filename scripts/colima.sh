#!/usr/bin/env bash
# Manage the AuthGuard Colima profile with the SSD-backed COLIMA_HOME always set.
# Usage: scripts/colima.sh start|stop|status
set -euo pipefail

cd "$(dirname "$0")/.."
AUTHGUARD_ENV_FILE="scripts/env.sh"
# shellcheck source=scripts/env.sh
. scripts/env.sh

PROFILE="$AUTHGUARD_COLIMA_PROFILE"
REPO_DIR="$(pwd)"

if [ "$AUTHGUARD_STORAGE" != "ssd" ]; then
    echo "SSD not found at $AUTHGUARD_SSD. This script manages the author's local Colima profile only." >&2
    echo "Elsewhere, use any Docker runtime you like." >&2
    exit 1
fi

run() {
    echo "+ COLIMA_HOME=$COLIMA_HOME COLIMA_CACHE_HOME=$COLIMA_CACHE_HOME $*"
    "$@"
}

case "${1:-}" in
    start)
        mkdir -p "$COLIMA_HOME" "$COLIMA_CACHE_HOME" "$AUTHGUARD_CACHE_ROOT"
        # Mounts: the repo (Compose bind mounts, ZAP reports) and the cache root
        # (scanner caches). Colima mounts only $HOME by default, which holds neither.
        run colima start --profile "$PROFILE" \
            --cpus 4 --memory 8 --disk 60 \
            --vm-type vz --mount-type virtiofs \
            --mount "$REPO_DIR:w" \
            --mount "$AUTHGUARD_CACHE_ROOT:w" \
            --activate
        ;;
    stop)
        run colima stop --profile "$PROFILE"
        ;;
    status)
        run colima status --profile "$PROFILE"
        echo "+ docker context show"
        docker context show
        ;;
    *)
        echo "Usage: $0 start|stop|status" >&2
        exit 2
        ;;
esac
