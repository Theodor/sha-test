# test/integration/cross/Dockerfile — image for the cross-LTS integration test.
#
# Parameterized by UBUNTU_VERSION (20.04, 22.04, 24.04). Built by
# test/integration/cross/run.sh as aij-test:$ver. The repo is mounted at /workspace at
# run time; nothing from the repo is baked into the image.
#
# The image provides the host prerequisites that cannot be bundled with aij
# itself: git (bootstrap test), curl/ca-certificates (downloads), jq (parsing
# `podman info --format json`), uidmap (newuidmap/newgidmap for rootless
# podman), and iptables (netavark network setup). Podman itself is bundled
# (statically-linked binaries from podman-static) — no system podman needed
# on any Ubuntu version. See docs/adr/ADR-005.md.

ARG UBUNTU_VERSION=20.04
FROM ubuntu:${UBUNTU_VERSION}

ARG UBUNTU_VERSION
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      git curl ca-certificates jq uidmap iptables \
    && rm -rf /var/lib/apt/lists/*

# TLS root CA certificates (mirrors tools/build-podman). Without these,
# podman image pulls fail with x509 certificate verification errors when a
# TLS-intercepting proxy intercepts registry traffic. The CAs are staged into the
# build context by test/integration/cross/run.sh.
COPY ca-certs/ /usr/local/share/ca-certificates/
RUN update-ca-certificates

# Create a non-root test user. Matches production (non-root on a shared EC2)
# and is required for rootless podman, which needs a real user with
# subuid/subgid entries. Some base images (e.g. ubuntu:24.04) ship a default
# user at uid 1000 and auto-allocate subuid ranges on useradd, so remove any
# pre-existing uid-1000 user and write the subuid/subgid files deterministically
# (exactly one testuser entry each).
RUN existing="$(getent passwd 1000 | cut -d: -f1)" \
    && if [ -n "$existing" ]; then userdel -r "$existing" 2>/dev/null || userdel "$existing" 2>/dev/null || true; fi \
    && useradd -m -u 1000 -s /bin/bash testuser \
    && printf 'testuser:100000:65536\n' > /etc/subuid \
    && printf 'testuser:100000:65536\n' > /etc/subgid

# XDG_RUNTIME_DIR base for rootless podman. systemd does not run inside these
# containers, so /run/user/1000 is created here and owned by testuser.
# run.sh additionally mounts a per-run tmpfs here for a clean, writable root.
RUN mkdir -p /run/user/1000 && chown testuser:testuser /run/user/1000

# Mount point for the repo (mounted by run.sh).
RUN mkdir /workspace
