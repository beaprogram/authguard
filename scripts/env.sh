# shellcheck shell=sh
# AuthGuard storage locations. SOURCE this file, do not execute it:
#   . scripts/env.sh
#
# On the author's machine everything (Colima VM, Docker images, Maven, tool caches)
# lives on the external SSD. On any machine without that volume (CI, a reviewer's
# laptop) tools fall back to their defaults and caches go to ./.cache in the repo,
# which is gitignored. See docs/decisions.md, D6.

AUTHGUARD_ROOT="$(cd "$(dirname "${AUTHGUARD_ENV_FILE:-scripts/env.sh}")/.." 2>/dev/null && pwd)"
AUTHGUARD_SSD="${AUTHGUARD_SSD:-/Volumes/PortableSSD}"
export AUTHGUARD_COLIMA_PROFILE="authguard"

if [ -d "$AUTHGUARD_SSD" ]; then
    export AUTHGUARD_STORAGE="ssd"
    # The cache root is shared with the Colima VM (D5). AUTHGUARD_CACHE may be preset to a folder inside
    # it, for example to test a fresh clone with empty caches (D20); it defaults to the root.
    export AUTHGUARD_CACHE_ROOT="$AUTHGUARD_SSD/.cache/authguard"
    export AUTHGUARD_CACHE="${AUTHGUARD_CACHE:-$AUTHGUARD_CACHE_ROOT}"
    # Colima VM disk, Lima state and Docker images (inside the VM disk).
    export COLIMA_HOME="$AUTHGUARD_SSD/.colima"
    # Colima's download cache (VM base images). Defaults to ~/Library/Caches/colima otherwise.
    export COLIMA_CACHE_HOME="$AUTHGUARD_CACHE_ROOT/colima"
    # Maven wrapper distribution (MAVEN_USER_HOME/wrapper).
    export MAVEN_USER_HOME="$AUTHGUARD_SSD/.m2"
    # Maven local repository. MAVEN_ARGS is read by the mvn launcher (Maven 3.9+), so this
    # machine-specific path never appears in a tracked file such as .mvn/maven.config.
    AUTHGUARD_M2_REPO_ARG="-Dmaven.repo.local=$MAVEN_USER_HOME/repository"
    case " ${MAVEN_ARGS:-} " in
        *" $AUTHGUARD_M2_REPO_ARG "*) ;;  # already set; sourcing twice must not duplicate it
        *) MAVEN_ARGS="${MAVEN_ARGS:+$MAVEN_ARGS }$AUTHGUARD_M2_REPO_ARG" ;;
    esac
    export MAVEN_ARGS
else
    # No SSD: leave Maven and Colima at their defaults (~/.m2, ~/.colima).
    export AUTHGUARD_STORAGE="default"
    export AUTHGUARD_CACHE_ROOT="$AUTHGUARD_ROOT/.cache"
    export AUTHGUARD_CACHE="${AUTHGUARD_CACHE:-$AUTHGUARD_CACHE_ROOT}"
fi

# Testcontainers does not follow Docker CLI contexts, so hand it the active context's socket.
# Works for Colima, Docker Desktop and plain Linux (CI) alike. An explicit DOCKER_HOST wins.
if [ -z "${DOCKER_HOST:-}" ] && command -v docker >/dev/null 2>&1; then
    AUTHGUARD_DOCKER_HOST="$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)"
    if [ -n "$AUTHGUARD_DOCKER_HOST" ]; then
        export DOCKER_HOST="$AUTHGUARD_DOCKER_HOST"
    fi
fi
# Colima's socket lives on the macOS side; inside the VM, containers (Testcontainers' Ryuk
# cleanup container) must mount the VM's own socket path instead.
case "${DOCKER_HOST:-}" in
    *colima*) export TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE="/var/run/docker.sock" ;;
esac

# Python tooling for benchmark/ (uv, pip). The virtualenv itself is benchmark/.venv (gitignored).
export UV_CACHE_DIR="$AUTHGUARD_CACHE/uv"
export UV_PYTHON_INSTALL_DIR="$AUTHGUARD_CACHE/uv-python"
export PIP_CACHE_DIR="$AUTHGUARD_CACHE/pip"

# Terraform provider binaries (the AWS provider is large); shared across terraform init runs.
export TF_PLUGIN_CACHE_DIR="$AUTHGUARD_CACHE/terraform-plugins"

# Scanner caches, bind-mounted into the pinned scanner containers (images.env).
export TRIVY_CACHE_HOST_DIR="$AUTHGUARD_CACHE/trivy"
export SEMGREP_CACHE_HOST_DIR="$AUTHGUARD_CACHE/semgrep"
export ZAP_HOME_HOST_DIR="$AUTHGUARD_CACHE/zap"
