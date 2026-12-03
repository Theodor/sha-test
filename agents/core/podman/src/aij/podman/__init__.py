"""Bundled Podman bootstrap and isolation for aij.

A pinned tarball of statically-linked Podman binaries (from
``mgoltzsche/podman-static``, repackaged by ``tools/build-podman`` and staged
on a shared tools directory) is extracted into ``$PROJ_HOME/.local/podman/``.  The binaries are
fully static (Alpine/musl) so they work on any Linux kernel regardless of the
host's glibc version.  An env overlay and rendered configs isolate aij's
Podman state from the user's system Podman/Docker.  See
``docs/adr/ADR-005.md``.
"""
