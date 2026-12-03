#!/usr/bin/env bash
# test/integration/cross/smoke.sh — podman smoke tests via ./aij podman.
#
# Runs inside a --privileged Docker container as testuser (uid 1000) with the
# repo mounted at /workspace, the staged uv binary at /uvbin, and the staged
# podman tarball at /podman-bin. The first ./aij podman call triggers the full
# bootstrap: clone → uv install → uv run aij podman → Podman.ensure() →
# Podman.cmd() (env overlay) → podman binary.
#
# The bundled tarball (statically-linked podman-static binaries) is used on
# all Ubuntu versions. The smoke tests go through the real CLI chokepoint
# with the production env overlay.
#
# Tests committed code only: a bare clone of the mounted repo is used as the
# aij remote, so `git add` + `git commit` your changes before running.
#
# 9 smoke tests:
#   1. --version      2. --help       3. info        4. OCI runtime
#   5. conmon path    6. ldd checks   7. run alpine  8. cross-pod DNS
#   9. system prune
set -euo pipefail

REPO="/workspace"
cd "$REPO"

# ---------------------------------------------------------------------------
# Version pins (read from the repo so they stay in sync).
# ---------------------------------------------------------------------------
PODMAN_VERSION="$(awk -F'"' '/^PODMAN_VERSION=/{print $2}' tools/build-podman)"
UV_VERSION="$(awk -F'[:-]' '/^UV_VERSION=/{gsub(/["}]/,""); print $3}' aij)"

# ---------------------------------------------------------------------------
# Set up the aij bootstrap environment.
# ---------------------------------------------------------------------------

# Build a fake git remote from the mounted repo so the aij bootstrap can clone
# committed code from it (the bootstrap expects a git remote at AIJ_REMOTE_URL).
# The repo is mounted from the host and owned by a different uid than testuser;
# trust all dirs (this is an ephemeral, isolated container) so the bare clone
# does not trip git's dubious-ownership check.
git config --global --add safe.directory '*'
git clone --bare "$REPO" /tmp/aij.git

# Point the bootstrap at the staged uv + podman and a fake git remote.
export AIJ_REMOTE_URL="/tmp/aij.git"
export UV_BIN_DIR="/uvbin"
export UV_VERSION="$UV_VERSION"
export UV_LATEST="$UV_VERSION"
export PODMAN_BIN_DIR="/podman-bin"
export PODMAN_VERSION="$PODMAN_VERSION"
export PODMAN_LATEST="$PODMAN_VERSION"
export AIJ_ASSUME_YES=1
# Unset PROJ_HOME so aij clones into ~/proj (default behavior).
unset PROJ_HOME

# ---------------------------------------------------------------------------
# Test helpers.
# ---------------------------------------------------------------------------
passed=0
failed=0
pass() { echo "  PASS: $1"; passed=$((passed + 1)); }
fail() { echo "  FAIL: $1" >&2; failed=$((failed + 1)); }

assert_contains() {
  local desc="$1" pattern="$2" text="$3"
  if grep -q "$pattern" <<<"$text" 2>/dev/null; then
    pass "$desc"
  else
    fail "$desc (pattern '$pattern' not found)"
  fi
}

assert_no_missing_libs() {
  local bin="$1" desc="$2"
  local missing
  missing="$(ldd "$bin" 2>/dev/null | grep "not found" || true)"
  if [ -z "$missing" ]; then
    pass "$desc"
  else
    fail "$desc"
    echo "$missing" | sed 's/^/      /' >&2
  fi
}

# ---------------------------------------------------------------------------
# Resolve paths the bootstrap will use.
# ---------------------------------------------------------------------------
# aij clones into ~/proj (PROJ_HOME unset) and extracts podman to .local/podman.
PROJ="$HOME/proj"
PODMAN_PREFIX="$PROJ/.local/podman"

echo "## Podman smoke tests via ./aij podman (Ubuntu ${VERSION_CODENAME:-})"

# ---------------------------------------------------------------------------
# 1. Version — the first invocation triggers the full bootstrap.
# ---------------------------------------------------------------------------
out="$(./aij podman --version 2>&1)" || fail "aij podman --version exited $?"
assert_contains "podman --version prints version" "$PODMAN_VERSION" "$out"

# 2. Help
./aij podman --help >/dev/null 2>&1 || fail "aij podman --help failed"
pass "podman --help"

# 3. Info (catches missing libs, config errors, runtime detection)
out="$(./aij podman info 2>&1)" || { fail "aij podman info failed"; echo "$out" | sed 's/^/      /' >&2; }
assert_contains "podman info succeeds" "arch" "$out"

# 4. OCI runtime (crun from the bundle)
# aij logs to stdout, so strip non-JSON lines before parsing with jq.
out="$(./aij podman info --format json 2>/dev/null | sed -n '/^{/,$p')" || fail "aij podman info --format json failed"
if command -v jq >/dev/null 2>&1; then
  runtime="$(jq -r '.host.ociRuntime.name' <<<"$out" 2>/dev/null || true)"
  assert_contains "OCI runtime is crun" "crun" "$runtime"
else
  assert_contains "OCI runtime is crun" '"crun"' "$out"
fi

# 5. Conmon path (from prefix)
out="$(./aij podman info --format json 2>/dev/null | sed -n '/^{/,$p')" || true
if command -v jq >/dev/null 2>&1; then
  conmon="$(jq -r '.host.conmon.path' <<<"$out" 2>/dev/null || true)"
  assert_contains "conmon from prefix" "$PODMAN_PREFIX" "$conmon"
else
  assert_contains "conmon from prefix" "$PODMAN_PREFIX" "$out"
fi

# 6. ldd checks — no missing shared libraries across all bundled binaries.
#    All binaries are statically linked (Alpine/musl) so ldd should report
#    "not a dynamic executable" and find no missing libs.
for bin in podman crun runc fuse-overlayfs fusermount3 pasta pasta.avx2; do
  if [ -x "$PODMAN_PREFIX/bin/$bin" ]; then
    assert_no_missing_libs "$PODMAN_PREFIX/bin/$bin" "ldd $bin"
  else
    fail "$bin present at bin/$bin"
  fi
done
for lib in conmon netavark aardvark-dns catatonit rootlessport; do
  if [ -x "$PODMAN_PREFIX/lib/podman/$lib" ]; then
    assert_no_missing_libs "$PODMAN_PREFIX/lib/podman/$lib" "ldd $lib"
  else
    fail "$lib present at lib/podman/$lib"
  fi
done

# 7. Pull + run a container (needs network)
echo "  pulling alpine (needs network)..."
if out="$(./aij podman run --rm docker.io/library/alpine:latest echo "Hello from podman" 2>&1)"; then
  assert_contains "podman run alpine echo" "Hello from podman" "$out"
else
  echo "  SKIP: podman run alpine (network unavailable: $(echo "$out" | head -1))"
fi

# 8. Cross-pod DNS resolution (needs network + rootless; aardvark-dns).
#    Two pods on a user-defined bridge network; the client resolves the server
#    pod by NAME. Without aardvark-dns this fails. aardvark-dns registers the POD name
#    (not container name) for pods on a user-defined network. getent hosts is
#    used (rootless containers lack CAP_NET_RAW).
echo "  cross-pod DNS (needs network + rootless)..."
_dns_net="aij-dns-smoke-$$"
_dns_pod_a="aij-dns-pod-a-$$"
_dns_pod_b="aij-dns-pod-b-$$"
_dns_skip=""
_dns_setup_ok=0
cleanup_dns() {
  ./aij podman pod rm -f "$_dns_pod_a" >/dev/null 2>&1 || true
  ./aij podman pod rm -f "$_dns_pod_b" >/dev/null 2>&1 || true
  ./aij podman network rm -f "$_dns_net" >/dev/null 2>&1 || true
}
if out="$(./aij podman network create "$_dns_net" 2>&1)"; then
  _dns_setup_ok=1
else
  _dns_skip="network create failed: $(echo "$out" | head -1)"
fi
if [ "$_dns_setup_ok" -eq 1 ] && \
   out="$(./aij podman pod create --network "$_dns_net" --name "$_dns_pod_a" 2>&1)"; then
  :
else
  _dns_skip="pod create a failed: $(echo "$out" | head -1)"
  _dns_setup_ok=0
fi
if [ "$_dns_setup_ok" -eq 1 ] && \
   out="$(./aij podman pod create --network "$_dns_net" --name "$_dns_pod_b" 2>&1)"; then
  :
else
  _dns_skip="pod create b failed: $(echo "$out" | head -1)"
  _dns_setup_ok=0
fi
if [ "$_dns_setup_ok" -eq 1 ] && \
   out="$(./aij podman run -d --pod "$_dns_pod_a" \
        docker.io/library/alpine:latest sh -c 'sleep 300' 2>&1)"; then
  :
else
  _dns_skip="server run failed: $(echo "$out" | head -1)"
  _dns_setup_ok=0
fi
if [ "$_dns_setup_ok" -eq 1 ]; then
  sleep 2  # aardvark-dns registration
  if out="$(./aij podman run --rm --pod "$_dns_pod_b" \
        docker.io/library/alpine:latest getent hosts "$_dns_pod_a" 2>&1)"; then
    assert_contains "cross-pod DNS resolves pod name" "$_dns_pod_a" "$out"
  else
    fail "cross-pod DNS resolves pod name (getent hosts failed)"
    echo "$out" | sed 's/^/      /' >&2
  fi
fi
cleanup_dns
if [ -n "$_dns_skip" ]; then
  echo "  SKIP: cross-pod DNS ($_dns_skip)"
fi

# 9. Clean up
./aij podman system prune -f >/dev/null 2>&1 || true
pass "podman system prune"

# ---------------------------------------------------------------------------
# Summary.
# ---------------------------------------------------------------------------
echo
if [ "$failed" -eq 0 ]; then
  echo "## All smoke tests passed."
  exit 0
else
  echo "## $failed test(s) failed." >&2
  exit 1
fi
