# Requirements and installation

## Overview

aij runs rootless Podman containers. Some prerequisites cannot be bundled and
must be present on the host. Running `./aij check` verifies all requirements
and prints instructions for anything missing.

## Setup

No clone is required — a launcher copy of the `aij` script on a shared tools
directory sets up `$AIJ_HOME` (aij's own clone, default `~/.local/share/aij`)
automatically. Your workspace `$PROJ_HOME` (default `~/proj`) is any directory
of repositories:

```sh
# 1. Set up $AIJ_HOME (cloned automatically if missing) and install podman.
/opt/aij-tools/aij init

# 2. Verify everything is ready.
/opt/aij-tools/aij check
```

`aij check` prints ✅ for each passing requirement and ❌ for each failure,
with a copy-paste fix command. If any check fails, it prints a link to this
guide.

## Troubleshooting

### git not found

```sh
sudo apt install git
```

### Shared tools directory not accessible

The shared tools directory at `/opt/aij-tools/` must be available (mounted or
otherwise provisioned). Alternatively set `UV_BIN_DIR` and `PODMAN_BIN_DIR` to
a location you control. If it is not, contact your sysadmin.

### kernel.unprivileged_userns_clone is not 1

```sh
echo 1 | sudo tee /proc/sys/kernel/unprivileged_userns_clone
```

To make it persistent across reboots:

```sh
echo 'kernel.unprivileged_userns_clone=1' | sudo tee /etc/sysctl.d/99-userns.conf
sudo sysctl -p /etc/sysctl.d/99-userns.conf
```

### newuidmap / newgidmap not found

```sh
sudo apt install uidmap
```

### No entry for user in /etc/subuid or /etc/subgid

```sh
sudo usermod --add-subuids 100000-165535 --add-subgids 100000-165535 $USER
```

### iptables or nftables not found

netavark (the rootless network backend bundled with Podman) requires
`iptables` or `nftables` on the host for bridge network setup.

```sh
sudo apt install iptables
```

See also [ADR-005](../adr/ADR-005.md) for the bundled Podman bootstrap design.
