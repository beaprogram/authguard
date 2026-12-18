#!/usr/bin/env bash
# Fails if a pinned image reference in images.env is missing, or differs, where it is copied:
# app/Dockerfile (ARG defaults) and compose.yaml (image:). Run by `make test`.
set -euo pipefail
cd "$(dirname "$0")/.."

status=0
check() {
    local key="$1" file="$2"
    local ref
    ref="$(grep -E "^${key}=" images.env | cut -d= -f2-)"
    if [ -z "$ref" ]; then
        echo "FAIL ${key} missing from images.env" >&2
        status=1
    elif ! grep -qF "$ref" "$file"; then
        echo "FAIL ${file} does not contain ${key} as pinned in images.env: ${ref}" >&2
        status=1
    else
        echo "ok   ${key} in ${file}"
    fi
}

check JDK_IMAGE app/Dockerfile
check JRE_IMAGE app/Dockerfile
check POSTGRES_IMAGE compose.yaml

# Every image: line in compose.yaml that pulls from a registry must carry a digest.
if grep -E '^\s*image:' compose.yaml | grep -v 'authguard/' | grep -vq '@sha256:'; then
    echo "FAIL compose.yaml has an image without a digest" >&2
    status=1
fi

exit "$status"
