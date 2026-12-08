# Requirements and installation

## Overview

One command sets everything up:

```sh
cd ~/work            # your workspace: any directory of repositories
/path/to/aij setup   # or straight to `aij up`, which runs setup when needed
```

After that: `aij up` starts opencode's server and waits until it answers at
http://127.0.0.1:4096 (for a browser); `aij opencode` opens the TUI, starting
the server first when it is not running.

`aij setup`:

- installs uv (from a shared tools copy at `$UV_BIN_DIR` if there is one,
  otherwise downloaded and checked against a pinned SHA-256);
- installs Podman under `$AIJ_HOME/.local/podman` (from a staged tarball at
  `$PODMAN_BIN_DIR` if there is one, otherwise the pinned upstream release,
  checksum-verified);
- checks the host prerequisites rootless Podman needs and, if any are missing,
  lists the root commands that fix them and runs them all in one `sudo` after
  one confirmation (packages `uidmap` and `iptables`, `/etc/subuid` and
  `/etc/subgid` ranges, and on hosts that restrict unprivileged user
  namespaces — Ubuntu 24.04 and later — an AppArmor profile for aij's Podman);
- creates the workspace if it is missing (after asking);
- asks once for each value the profile needs and has not got (for the JDK team's
  profile: `LLM_BASE_URL`, `LLM_API_KEY`), saving it under
  `$PROJ_HOME/.aij/secrets/` (mode 0600). An environment variable of the same
  name always takes precedence.

Without a terminal (CI), nothing is asked: missing values and host fixes are
reported and the command fails. `AIJ_ASSUME_YES=1` answers yes to the
confirmations.

`aij check` verifies the installation without changing anything.

Downloads go to GitHub by default. To use a mirror, set `UV_DOWNLOAD_URL`, or
stage files in a shared tools directory (`UV_BIN_DIR`, `PODMAN_BIN_DIR`;
`tools/build-podman` builds the Podman tarball).

## Troubleshooting

`aij setup` runs these fixes itself; the sections below are the manual
equivalents.

### git not found

```sh
sudo apt install git
```

### uv download failed

Set `UV_DOWNLOAD_URL` to a reachable copy of the uv release tarball, or
`UV_BIN_DIR` to a directory holding `<version>/uv`.

### AppArmor: the host restricts unprivileged user namespaces

`aij setup` writes `/etc/apparmor.d/aij-podman-<hash>`, a profile that lets
aij's own Podman binary create user namespaces (the system Podman package
ships the same profile for `/usr/bin/podman`), and loads it with
`apparmor_parser -r`.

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


When an agent terminal reports `NoNewPrivs=1`, its process cannot gain the
privileges that the UID/GID mapping helpers need. Run `aij check --offline`
and `aij up` from your regular host terminal. This starts the rootless pods
under your account.
