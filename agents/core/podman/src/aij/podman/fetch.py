"""Download the pinned upstream Podman release and lay it out as aij's prefix.

Used when no staged tarball exists under ``$PODMAN_BIN_DIR`` (a shared tools
directory stays an option for offline sites). The upstream tarball from
``mgoltzsche/podman-static`` is fetched once into ``$AIJ_HOME/.local/cache``,
checked against a pinned SHA-256, and restructured the same way
``tools/build-podman`` does: ``bin/``, ``lib/podman/``, ``share/containers/``.
"""

from __future__ import annotations

import hashlib
import shutil
import tarfile
import tempfile
import urllib.request
from pathlib import Path

from aij.core.logging import get_logger

logger = get_logger("aij.podman")

UPSTREAM_URL = (
    "https://github.com/mgoltzsche/podman-static/releases/download/"
    "v{version}/podman-linux-amd64.tar.gz"
)
# SHA-256 of the upstream podman-linux-amd64.tar.gz, per pinned version.
UPSTREAM_SHA256 = {
    "5.8.4": "a58765fe8be6ab3fb79f892f1a027b4ce4a7e8eb589df1ef960c167cbde08d69",
}

_BINS = (
    "podman",
    "crun",
    "runc",
    "fuse-overlayfs",
    "fusermount3",
    "pasta",
    "pasta.avx2",
)
_LIBS = ("conmon", "netavark", "aardvark-dns", "catatonit", "rootlessport")
_CONFIGS = ("seccomp.json", "registries.conf", "policy.json")


def download(version: str, cache_dir: Path) -> Path:
    """Return the verified upstream tarball for ``version``, downloading it once."""
    expected = UPSTREAM_SHA256.get(version)
    if expected is None:
        msg = (
            f"no pinned checksum for podman {version}; stage a tarball with "
            "tools/build-podman and set PODMAN_BIN_DIR"
        )
        raise RuntimeError(msg)
    cache_dir.mkdir(parents=True, exist_ok=True)
    target = cache_dir / f"podman-static-{version}-amd64.tar.gz"
    if target.is_file() and _sha256(target) == expected:
        return target
    url = UPSTREAM_URL.format(version=version)
    logger.info("downloading podman %s from %s", version, url)
    partial = target.with_suffix(".part")
    with urllib.request.urlopen(url, timeout=60) as resp, partial.open("wb") as out:  # noqa: S310 (fixed https URL)
        shutil.copyfileobj(resp, out)
    actual = _sha256(partial)
    if actual != expected:
        partial.unlink()
        msg = f"podman {version} download: checksum {actual} != pinned {expected}"
        raise RuntimeError(msg)
    partial.replace(target)
    return target


def install_upstream(tarball: Path, prefix: Path) -> None:
    """Extract an upstream tarball into ``prefix`` in aij's layout."""
    with tempfile.TemporaryDirectory(dir=prefix.parent) as tmp:
        with tarfile.open(tarball, "r:gz") as tf:
            tf.extractall(tmp, filter="tar")
        src = Path(tmp) / "podman-linux-amd64"
        if not src.is_dir():
            msg = f"unexpected layout in {tarball}"
            raise RuntimeError(msg)
        for sub, names, dest in (
            ("usr/local/bin", _BINS, "bin"),
            ("usr/local/lib/podman", _LIBS, "lib/podman"),
            ("etc/containers", _CONFIGS, "share/containers"),
        ):
            (prefix / dest).mkdir(parents=True, exist_ok=True)
            for name in names:
                file = src / sub / name
                if file.is_file():
                    shutil.copy2(file, prefix / dest / name)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
