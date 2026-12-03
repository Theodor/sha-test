# Downloading, testing, and publishing the podman-static tarball

This is a **maintainer-only** procedure. End users get the prebuilt tarball
automatically via the `aij` Python CLI, which extracts it from the shared tools
directory into `$PROJ_HOME/.local/podman/`. The tarball (statically-linked
binaries from `mgoltzsche/podman-static`) is used on **all** Ubuntu LTS — no
system podman is needed. See `docs/adr/ADR-005.md` for the full rationale.

## Prerequisites

The build host needs:

- **Network access** — to download the upstream tarball from GitHub
  releases.
- **TLS-intercepting proxy root CAs** installed at `/usr/local/share/ca-certificates/`
  (so curl can verify TLS when downloading from GitHub).

The build host does **not** need: Docker, system podman, system Go, or admin
access. `tools/build-podman` downloads the upstream tarball, restructures it
into our prefix layout, and writes a new tarball + `.sha256` checksum.

## What gets downloaded

A single upstream release tarball from
`https://github.com/mgoltzsche/podman-static/releases/download/v<VERSION>/podman-linux-amd64.tar.gz`
contains statically-linked (Alpine/musl) binaries for Podman and all its
helpers. `tools/build-podman` downloads, restructures, and repackages it.

The version is pinned in `tools/build-podman` (single source of truth):

| Variable         | Value  | Source                                      |
| ---------------- | ------ | ------------------------------------------- |
| PODMAN_VERSION   | 5.8.4  | mgoltzsche/podman-static release tag        |

The repackaged tarball layout (extracted as `podman/` under
`$PROJ_HOME/.local/`):

```
podman/
  bin/              podman, crun, runc, fuse-overlayfs, fusermount3, pasta, pasta.avx2
  lib/podman/       conmon, netavark, aardvark-dns, catatonit, rootlessport
  share/containers/ seccomp.json, registries.conf, policy.json
```

Systemd units, shell completions, quadlet, and the upstream
`containers.conf`/`storage.conf` are skipped (aij renders its own).

## Build (download + repackage)

```sh
tools/build-podman
```

This downloads the upstream tarball, restructures it into the prefix layout
above, and writes the repackaged tarball to
`.sandbox/podman-<VERSION>-amd64.tar.gz` plus a `.sha256` checksum. The
download takes ~10 seconds (32 MB tarball).

Options:

```sh
tools/build-podman --no-cache     # re-download even if already cached in .sandbox/
tools/build-podman --output DIR   # write tarball to DIR/ instead of .sandbox/
```

## Test (cross-LTS Docker)

```sh
test/integration/cross/run.sh
```

This runs the repackage (if needed), then for each Ubuntu LTS (20.04, 22.04,
24.04) runs the podman smoke tests inside a `--privileged` container as a
non-root testuser (uid 1000):

1. **Podman smoke tests** — `test/integration/cross/smoke.sh` exercises the
   full `./aij podman` production path with the bundled tarball on all LTS.

Tests performed (per Ubuntu version):

1. `podman --version` — prints the version
2. `podman --help` — lists commands
3. `podman info` — succeeds (catches missing libs, config errors, runtime
   detection)
4. OCI runtime is crun
5. conmon path is from the prefix
6. `ldd` on all bundled binaries — all report "not a dynamic executable"
   (statically linked)
7. `podman run --rm alpine echo "Hello from podman"` — full rootless run
   (needs network; skipped if unavailable)
8. cross-pod DNS resolution — two pods on a user-defined bridge network,
   client reaches the server by **pod name** via aardvark-dns (needs network
   + rootless; skipped if unavailable)
9. `podman system prune` — cleanup

Tests 1–6 and 9 don't need network; tests 7–8 pull `alpine:latest` from
`docker.io` and are skipped if the network is unavailable.

Options:

```sh
test/integration/cross/run.sh --no-build      # use the existing tarball in .sandbox/
test/integration/cross/run.sh --no-cache      # force a clean re-download + repackage
test/integration/cross/run.sh --ubuntu 22.04  # test a single Ubuntu version only
```

### Host prerequisites

The build host needs **Docker**. The podman smoke-test containers run with
`--privileged`, which provides the rootless user-namespace support that the
bundled podman cannot bring itself. The Docker image
(`test/integration/cross/Dockerfile`) installs `git`, `uidmap`
(`newuidmap`/`newgidmap`), and `iptables` (for netavark network setup),
creates a `testuser` with `/etc/subuid` + `/etc/subgid` entries, matching
the production rootless-podman prereqs.

### Note on committed code

The smoke tests clone a bare copy of the repo as the aij git remote, so they
test **committed** code. `git add` + `git commit` your changes before running.

## Publish to the shared tools directory

After a successful build + test, stage the tarball on the shared tools directory so
the `aij` Python CLI can fetch it:

```sh
VERSION=5.8.4
TOOLS_DIR=/opt/aij-tools/podman/$VERSION

mkdir -p "$TOOLS_DIR"
cp .sandbox/podman-${VERSION}-amd64.tar.gz "$TOOLS_DIR/"
cp .sandbox/podman-${VERSION}-amd64.tar.gz.sha256 "$TOOLS_DIR/"

chmod 755 "$TOOLS_DIR"
chmod 644 "$TOOLS_DIR"/*
```

The bootstrap expects the tarball at:

```
$PODMAN_BIN_DIR/$PODMAN_VERSION/podman-$PODMAN_VERSION-amd64.tar.gz
```

where `PODMAN_BIN_DIR` defaults to `/opt/aij-tools/podman` and
`PODMAN_VERSION` defaults to `5.8.4` (both set in the Python CLI).

### Verify the staged tarball

From any host with access to the shared tools directory:

```sh
VERSION=5.8.4
TOOLS_DIR=/opt/aij-tools/podman/$VERSION
TARBALL=$TOOLS_DIR/podman-${VERSION}-amd64.tar.gz

# Verify checksum
sha256sum -c "$TOOLS_DIR/podman-${VERSION}-amd64.tar.gz.sha256"

# Quick extract + version check
tmp=$(mktemp -d)
tar xzf "$TARBALL" -C "$tmp"
"$tmp/podman/bin/podman" --version
rm -rf "$tmp"
```

## Updating the version

1. Edit `tools/build-podman` — update `PODMAN_VERSION`.
2. Run `test/integration/cross/run.sh` — build + test across all LTS.
3. If tests pass, publish to the shared tools directory (see above).
4. Update `PODMAN_VERSION` (and `PODMAN_LATEST` if appropriate) in the Python
   CLI config (`core/podman/src/aij/podman/env.py`).
5. Commit all changes.
