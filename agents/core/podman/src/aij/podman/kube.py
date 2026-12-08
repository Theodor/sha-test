"""Kube rendering and the Podman build/run orchestration.

This module is the Podman side of the ``aij up`` pipeline (ADR-004/006). It
accepts plain data (manifest file paths,
build specs) from the caller and drives everything through the single
:func:`aij.podman.env.Podman.cmd` chokepoint, so aij's Podman never clashes
with the system Podman/Docker.

- :func:`render_kube_yaml` concatenates selected native-k8s manifests into one
  multi-document ``kube.yaml`` and substitutes ``${PROJ_HOME}`` / ``$PROJ_HOME``
  host-path placeholders. AIJ does not modify manifests otherwise; it is a
  thin selector and concatenator (ADR-004).
- :func:`build_images` runs ``podman build`` for each selected ``image_$name``.
- :func:`fingerprints`, :func:`changed` and :func:`pod_states` let ``aij up``
  skip the restart when nothing the pods depend on changed, and say why when
  it restarts.
- :func:`play` creates the shared ``aij`` network if missing (ADR-006) and runs
  ``podman kube play --network=aij``.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, cast

import yaml

from aij.core.logging import SUCCESS_LEVEL, get_logger

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from aij.podman.env import Podman

logger = get_logger("aij.podman")

_NETWORK = "aij"


@dataclass(frozen=True)
class ImageBuildSpec:
    """One image to build: a tag and its build context directory."""

    tag: str
    context: Path


def render_kube_yaml(
    manifests: Sequence[Path],
    proj_home: Path,
    out: Path,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Concatenate native-k8s manifests into ``out`` (``kube.yaml``).

    Each manifest is read as text, leading ``---`` document separators are
    stripped, and ``${PROJ_HOME}`` / ``$PROJ_HOME`` placeholders are replaced
    with ``proj_home`` (the hostPath volumes in the opencode/code-server/proj
    pods mount ``$PROJ_HOME``). The documents are joined with ``---`` into a
    single multi-document YAML file for ``podman kube play``.

    ``env`` holds the values of the variables the selected ``AijEnv``
    components declare; each ``${NAME}`` placeholder is replaced with its
    value. They may be secrets, so the file is written with mode 0600.
    """
    out.parent.mkdir(parents=True, exist_ok=True)
    home = str(proj_home)
    docs: list[str] = []
    for manifest in manifests:
        text = manifest.read_text()
        text = text.replace("${PROJ_HOME}", home).replace("$PROJ_HOME", home)
        for name, value in (env or {}).items():
            text = text.replace("${" + name + "}", value)
        text = text.strip()
        if text.startswith("---"):
            text = text[3:].lstrip()
        if text:
            docs.append(text)
    out.unlink(missing_ok=True)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("\n---\n".join(docs) + ("\n" if docs else ""))
    logger.info("rendered %s (%d documents)", out, len(docs))
    return out


def build_images(podman: Podman, specs: Sequence[ImageBuildSpec]) -> None:
    """Build each image via ``podman build -t <tag> <context>``.

    Build output is streamed to the terminal (not captured) so the user sees
    progress. Raises :class:`RuntimeError` on the first failing build.
    """
    for spec in specs:
        logger.info("building image %s", spec.tag)
        result = podman.cmd("build", "-t", spec.tag, str(spec.context))
        if result.returncode != 0:
            msg = f"podman build failed for {spec.tag} (exit {result.returncode})"
            raise RuntimeError(msg)
        logger.log(SUCCESS_LEVEL, "built image %s", spec.tag)


def play(
    podman: Podman,
    kube_yaml: Path,
    network: str = _NETWORK,
) -> None:
    """Run the rendered ``kube.yaml`` on a shared network via ``kube play``.

    Creates ``network`` if it does not already exist (idempotent), then runs
    ``podman kube play --replace --network=<network> <kube.yaml>``. ``--replace``
    tears down any pods from a previous ``aij up`` and recreates them, so
    ``aij up`` is idempotent (ADR-004: ``aij up`` applies the full ``kube.yaml``).
    Raises :class:`RuntimeError` if the play fails.
    """
    _ensure_network(podman, network)
    logger.info("starting pods from %s", kube_yaml)
    result = podman.cmd(
        "kube", "play", "--replace", "--network", network, str(kube_yaml)
    )
    if result.returncode != 0:
        msg = f"podman kube play failed (exit {result.returncode})"
        raise RuntimeError(msg)
    logger.log(SUCCESS_LEVEL, "pods started on network %s", network)


def _ensure_network(podman: Podman, network: str) -> None:
    exists = podman.cmd("network", "exists", network, capture_output=True)
    if exists.returncode == 0:
        return
    logger.info("creating network %s", network)
    result = podman.cmd("network", "create", network)
    if result.returncode != 0:
        msg = f"podman network create {network} failed (exit {result.returncode})"
        raise RuntimeError(msg)


_SKIP_DIRS = frozenset({"__pycache__", ".venv", ".pytest_cache", ".ruff_cache"})


def pod_names(kube_yaml: Path) -> list[str]:
    """Return the ``metadata.name`` of each Pod in a rendered ``kube.yaml``."""
    names: list[str] = []
    for raw in yaml.safe_load_all(kube_yaml.read_text()):
        if not isinstance(raw, dict):
            continue
        doc = cast("dict[str, object]", raw)
        if doc.get("kind") != "Pod":
            continue
        metadata = doc.get("metadata")
        name = (
            cast("dict[str, object]", metadata).get("name")
            if isinstance(metadata, dict)
            else None
        )
        if not isinstance(name, str) or not name.strip():
            msg = f"{kube_yaml}: Pod needs metadata.name for ownership"
            raise ValueError(msg)
        names.append(name)
    return names


def fingerprints(
    podman: Podman,
    inputs: Mapping[str, Path],
    image_tags: Sequence[str],
) -> dict[str, str]:
    """Per-item digests of everything running pods depend on.

    ``inputs`` maps a label to a file or directory (followed through symlinks;
    caches skipped), e.g. the rendered config and each selected component;
    each of ``image_tags`` contributes its image ID under ``image <tag>``.
    """
    digests: dict[str, str] = {}
    for label, root in inputs.items():
        h = hashlib.sha256()
        for path in _files(root):
            h.update(
                str(path.relative_to(root) if path != root else path.name).encode()
            )
            h.update(b"\0" + path.read_bytes() + b"\0")
        digests[label] = h.hexdigest()
    for tag in image_tags:
        result = podman.cmd(
            "image", "inspect", "--format", "{{.Id}}", tag, capture_output=True
        )
        digests[f"image {tag}"] = (result.stdout or "").strip()
    return digests


def changed(old: Mapping[str, str], new: Mapping[str, str]) -> list[str]:
    """Labels whose digest differs between ``old`` and ``new`` (added/removed too)."""
    return sorted(k for k in old.keys() | new.keys() if old.get(k) != new.get(k))


def pod_states(podman: Podman, names: Sequence[str]) -> dict[str, str]:
    """Return each named pod's state (``Running``, ``Exited``, ...; ``missing``)."""
    states: dict[str, str] = {}
    for name in names:
        result = podman.cmd(
            "pod", "inspect", "--format", "{{.State}}", name, capture_output=True
        )
        out = (result.stdout or "").strip()
        if result.returncode == 0 and out:
            states[name] = out
        else:
            exists = podman.cmd("pod", "exists", name, capture_output=True)
            states[name] = "missing" if exists.returncode == 1 else "unknown"
    return states


def container_log_tail(podman: Podman, container: str, lines: int = 20) -> str:
    """Return the last ``lines`` of a container's log ('' when unavailable)."""
    result = podman.cmd("logs", "--tail", str(lines), container, capture_output=True)
    if result.returncode != 0:
        return ""
    return ((result.stdout or "") + (result.stderr or "")).strip()


def _files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    if not root.is_dir():
        return []
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=True):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        found.extend(Path(dirpath) / f for f in sorted(filenames))
    return found
