#!/usr/bin/env bash
# Run the pinned Semgrep image on the current directory, offline.
#   scripts/semgrep.sh <semgrep arguments...>
# The current directory is mounted at /src and is the working directory inside the container,
# so pass paths relative to it. No network (--network none), no metrics, no version check.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image="$(grep -E '^SEMGREP_IMAGE=' "$here/images.env" | cut -d= -f2-)"
[ -n "$image" ] || { echo "SEMGREP_IMAGE missing from images.env" >&2; exit 2; }
exec docker run --rm --network none \
  -e SEMGREP_SEND_METRICS=off -e SEMGREP_ENABLE_VERSION_CHECK=0 \
  -v "$PWD":/src -w /src "$image" semgrep "$@"
