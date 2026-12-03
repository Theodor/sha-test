from __future__ import annotations

import os

_PODMAN_ENV = (
    "PODMAN_VERSION",
    "PODMAN_LATEST",
    "PODMAN_BIN_DIR",
    "PROJ_HOME",
)

for _var in _PODMAN_ENV:
    os.environ.pop(_var, None)
