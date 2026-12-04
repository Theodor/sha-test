#!/usr/bin/env bash
# test/integration/cross/run.sh — Docker-based integration test across Ubuntu LTS.
#
# For each Ubuntu LTS (20.04, 22.04, 24.04):
#   1. Runs test/integration/local/aij (bootstrap test) inside a container.
#   2. Runs podman smoke tests via ./aij podman inside a --privileged container.
#
# On 20.04 the smoke tests use the bundled podman tarball (focal has no system
# podman). On 22.04+ the smoke tests use the system podman (apt-installed in
# the test image). The podman tarball is only built when 20.04 is in the test
# matrix.
#
# Usage:
#   test/integration/cross/run.sh              # build podman tarball (if needed) + test all LTS
#   test/integration/cross/run.sh --no-build   # use existing podman tarball
#   test/integration/cross/run.sh --no-cache   # force clean rebuild
#   test/integration/cross/run.sh --ubuntu 22.04  # test one version only
#
# Requires Docker on the host plus network access (uv downloads Python + PyPI,
# podman smoke tests pull alpine). Maintainer script — not part of tools/test.
set -euo pipefail

cd "$(dirname "$0")/../../.."

REPO="$(pwd)"
SANDBOX=".sandbox"

NO_BUILD=""
BUILD_NO_CACHE=""
UBUNTU_VERSION=""

while [ $# -gt 0 ]; do
  case "$1" in
    --no-build) NO_BUILD=1 ;;
    --no-cache) BUILD_NO_CACHE="--no-cache" ;;
    --ubuntu) shift; UBUNTU_VERSION="${1:?--ubuntu requires a version}" ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift || true
done

# ---------------------------------------------------------------------------
# Determine Ubuntu versions to test.
# ---------------------------------------------------------------------------
if [ -n "$UBUNTU_VERSION" ]; then
  VERSIONS=("$UBUNTU_VERSION")
else
  VERSIONS=("20.04" "22.04" "24.04")
fi

# ---------------------------------------------------------------------------
# Version pins — read from the repo so they stay in sync with the sources.
# ---------------------------------------------------------------------------
PODMAN_VERSION="$(awk -F'"' '/^PODMAN_VERSION=/{print $2}' tools/build-podman)"
# The aij script line is: UV_VERSION="${UV_VERSION:-0.12.7}" — extract the
# default after ":-".
UV_VERSION="$(awk -F'[:-]' '/^UV_VERSION=/{gsub(/["}]/,""); print $3}' aij)"
TARBALL="$SANDBOX/podman-${PODMAN_VERSION}-amd64.tar.gz"

# ---------------------------------------------------------------------------
# Temp cleanup.
# ---------------------------------------------------------------------------
_TMPDIR=""
_cleanup() { [ -n "$_TMPDIR" ] && rm -rf "$_TMPDIR" || true; }
trap _cleanup EXIT

# ---------------------------------------------------------------------------
# Build or locate the podman tarball (needed on all LTS — the bundled
# statically-linked binaries are used everywhere).
# ---------------------------------------------------------------------------
if [ -z "$NO_BUILD" ]; then
  echo "## Building podman ${PODMAN_VERSION}..."
  tools/build-podman $BUILD_NO_CACHE
else
  if [ ! -f "$TARBALL" ]; then
    echo "Error: tarball not found at $TARBALL (run without --no-build first)" >&2
    exit 1
  fi
  echo "## Using existing tarball: $TARBALL"
fi

# Stage the podman tarball into the directory structure the Python CLI expects:
#   $PODMAN_BIN_DIR/$PODMAN_VERSION/podman-$PODMAN_VERSION-amd64.tar.gz
# Mounted read-only at /podman-bin in the container.
STAGE_DIR="$SANDBOX/podman-stage"
mkdir -p "$STAGE_DIR/$PODMAN_VERSION"
cp "$TARBALL" "$STAGE_DIR/$PODMAN_VERSION/"
echo "## Staged podman tarball -> $STAGE_DIR/$PODMAN_VERSION/"

# ---------------------------------------------------------------------------
# Stage the uv binary. Downloaded from GitHub releases (the aij bootstrap
# copies it from $UV_BIN_DIR/$UV_VERSION/uv). Mounted read-only at /uvbin.
# The release asset is a tarball; extract just the uv binary.
# ---------------------------------------------------------------------------
UV_DIR="$SANDBOX/uv/$UV_VERSION"
if [ ! -f "$UV_DIR/uv" ]; then
  echo "## Staging uv ${UV_VERSION}..."
  mkdir -p "$UV_DIR"
  _TMPDIR="$(mktemp -d)"
  curl -fsSL -o "$_TMPDIR/uv.tar.gz" \
    "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-x86_64-unknown-linux-gnu.tar.gz"
  tar xzf "$_TMPDIR/uv.tar.gz" -C "$_TMPDIR"
  cp "$_TMPDIR/uv-x86_64-unknown-linux-gnu/uv" "$UV_DIR/uv"
  chmod +x "$UV_DIR/uv"
  rm -rf "$_TMPDIR"; _TMPDIR=""
fi
echo "## Staged uv binary -> $UV_DIR/uv"

# ---------------------------------------------------------------------------
# Stage TLS root CAs into the test build context (mirrors tools/build-podman).
# Without these, podman image pulls fail with x509 verification errors when a
# TLS-intercepting proxy intercepts registry traffic.
# ---------------------------------------------------------------------------
TEST_CTX="$SANDBOX/test-context"
mkdir -p "$TEST_CTX/ca-certs"
cp test/integration/cross/Dockerfile "$TEST_CTX/"
cp /usr/local/share/ca-certificates/*.crt "$TEST_CTX/ca-certs/" 2>/dev/null || true
cp /usr/local/share/ca-certificates/*.pem "$TEST_CTX/ca-certs/" 2>/dev/null || true

# ---------------------------------------------------------------------------
# Run tests for each Ubuntu version.
# ---------------------------------------------------------------------------
FAILED=0

for ver in "${VERSIONS[@]}"; do
  echo
  echo "============================================================"
  echo "## Ubuntu $ver"
  echo "============================================================"

  echo "## Building Docker image aij-test:$ver..."
  docker build --build-arg UBUNTU_VERSION="$ver" -t "aij-test:$ver" "$TEST_CTX"

  ver_failed=0

  # 1. Bootstrap integration test. Only needs bash + git, so a plain
  #    non-privileged container is enough. The test manages its own HOME and
  #    temp dirs; it does not use the staged uv or podman.
  echo "## [Ubuntu $ver] bootstrap integration test..."
  if docker run --rm --user 1000 -v "$REPO:/workspace" \
       "aij-test:$ver" bash -c 'cd /workspace && test/integration/local/aij'; then
    echo "## [Ubuntu $ver] bootstrap integration test: PASS"
  else
    echo "## [Ubuntu $ver] bootstrap integration test: FAIL" >&2
    ver_failed=1
  fi

  # 2. Podman smoke tests. --privileged provides rootless user namespaces and
  #    /dev/fuse (for fuse-overlayfs with the overlay storage driver). The
  #    tmpfs at /run/user/1000 gives testuser a clean, writable XDG_RUNTIME_DIR
  #    base (Podman.env_overlay uses /run/user/$uid/aij).
  echo "## [Ubuntu $ver] podman smoke tests..."
  if docker run --rm --privileged --user 1000 \
       -v "$REPO:/workspace" \
       -v "$SANDBOX/uv:/uvbin:ro" \
       -v "$SANDBOX/podman-stage:/podman-bin:ro" \
       --tmpfs /run/user/1000:uid=1000,gid=1000,mode=0700 \
       "aij-test:$ver" \
       bash -c 'cd /workspace && test/integration/cross/smoke.sh'; then
    echo "## [Ubuntu $ver] podman smoke tests: PASS"
  else
    echo "## [Ubuntu $ver] podman smoke tests: FAIL" >&2
    ver_failed=1
  fi

  [ "$ver_failed" -ne 0 ] && FAILED=1
done

# ---------------------------------------------------------------------------
# Summary.
# ---------------------------------------------------------------------------
echo
echo "============================================================"
if [ "$FAILED" -eq 0 ]; then
  echo "## All versions passed."
  exit 0
else
  echo "## One or more versions failed." >&2
  exit 1
fi
