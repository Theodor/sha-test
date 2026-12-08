# CLI reference

This document describes the `aij` command. It is split in two parts:

- **Bootstrap environment variables** — read by the `aij` shell bootstrap
  (`aij` in the repo root). These are the only variables in effect today.
- **Python CLI** — the `aij` command implemented in Python
  (`core/cli`). Not yet implemented; this section is a placeholder.

## Bootstrap environment variables

These are read by the thin bash bootstrap before Python is involved. All have
sensible defaults and are overridable via the environment (useful for CI and
tests).

### `--help` before the environment is configured

When `aij --help` (or `aij -h`) is passed, the bootstrap attempts the full
setup. If the environment is already configured, `--help` is forwarded to the
Python CLI, which prints the real help. If setup fails (e.g. `$AIJ_HOME` is
missing or not a valid clone, or the pinned uv is unavailable), the bootstrap
prints a short help stub to stderr followed by the actual error messages, then
exits non-zero.

| Variable | Default | Description |
|---|---|---|
| `AIJ_HOME` | the clone the script runs from, else `$HOME/.local/share/aij` | Path to the aij repo clone. A single trailing slash, if present, is stripped. |
| `PROJ_HOME` | `$HOME/work` | The workspace: any directory of repositories (not required to be a clone). Per-workspace state goes to `$PROJ_HOME/.aij/`. A trailing slash is stripped. |
| `AIJ_REMOTE_URL` | `https://example.com/aij.git` | Git remote that `$AIJ_HOME` must be a clone of. Cloned into `$AIJ_HOME` when absent; a directory that is a clone of a different remote is rejected. Identity is compared by URL tail, so ssh and https forms of the same repo match. |
| `UV_VERSION` | `0.12.7` | Pinned `uv` version to install. The binary is sourced from `$UV_BIN_DIR/$UV_VERSION/uv`. |
| `UV_LATEST` | `0.12.7` | Latest known `uv` version. When `UV_VERSION` differs from this, the bootstrap warns that the pinned version is behind latest. |
| `UV_BIN_DIR` | `/opt/aij-tools/uv` | Directory holding per-version `uv` binaries at `$UV_BIN_DIR/<version>/uv` (a shared, world-readable copy on a shared tools directory). This is the only source of `uv`; the system `uv` is never used. |
| `AIJ_ASSUME_YES` | _(unset)_ | When non-empty, all prompts are auto-accepted (non-interactive; for CI and tests). When unset and stdin is not a tty, prompts are auto-refused so an unexpected prompt never hangs. |

### Variables set by the bootstrap when running the CLI

When the bootstrap hands off to the Python CLI, it runs uv with:

- `UV_SYSTEM_CERTS=1` — use the native/system TLS certificate store.
- `UV_MANAGED_PYTHON=1` — only use uv-downloaded Python interpreters, never a
  system Python.

These are not user-configurable; they are part of the bootstrap contract.

## Python CLI

The Python `aij` command (`core/cli`, entry point `aij.cli:main`) is a
Typer app (see [ADR-003](../adr/ADR-003.md)). `init`, `check`, and `podman`
bootstrap and run the isolated Podman from `aij-podman` (`core/podman`, see
[ADR-005](../adr/ADR-005.md)). Only `checkout` is still a stub that logs `not
implemented yet` (error) and exits with code 1.

`PROFILE` defaults to the workspace's profile (the last `aij up
PROFILE`, recorded in `$PROJ_HOME/.aij/profile`), else `proj`. Pods belong
to the workspace that started them: commands refuse to replace or attach to
another workspace's pods ([ADR-012](../adr/ADR-012.md)).

| Command | Arguments | Description |
|---|---|---|
| `aij init` | — | Install aij's Podman under `$AIJ_HOME` and verify OS requirements. On failure, prints a clean error with a link to [install.md](../guide/install.md). |
| `aij check` | `[PROFILE] [--offline]` | Check the installation (host requirements, aij's Podman), then the workspace: the configuration renders with your overrides, agent cards and the default agent, model references, the model gateway (`GET /models` with the key), remote MCP servers such as Jira (`initialize`), the repositories and their branches, tools, the pods, the opencode server, and whether the running opencode has the current configuration and access rules. ✅ / ⚠️ / ❌ with a fix for each problem; exit 1 on ❌. Changes nothing; `--offline` skips the network requests. |
| `aij setup` | `[PROFILE]` | Install and configure everything a profile needs (asks once for sudo); `aij up` runs it when needed. |
| `aij ls` | — | List all components and their direct dependencies (pods first). |
| `aij up` | `[PROFILE] [--force]` | Set up when needed, render, build, and restart the profile's pods when something changed (asks first when opencode is in use); then wait for the opencode server. See [ADR-009](../adr/ADR-009.md). |
| `aij config` | `[opencode\|proj-env] [--profile P]` | Show the effective configuration and your local overrides, or print that effective file. |
| `aij access` | `[PATH [read\|write\|hide\|reset]]` | Show the access rules for the agents' pod, what applies to `PATH`, or set your rule for `PATH` in `$PROJ_HOME/access.local.yaml`. See [access.md](../guide/access.md). |
| `aij down` | `[--force]` | Stop and remove the workspace's pods (asks first when opencode is in use); sessions, settings, images and the network stay. |
| `aij sync` | `[PROFILE] [--force]` | The same as `aij up`. |
| `aij checkout` | — | Not implemented yet: clone the project's repositories by hand (see the README). |
| `aij opencode` | `[args...]` | Execute an opencode command (pass-through args); with none, the TUI. Starts the workspace's profile when opencode is not running. |
| `aij podman` | `[args...]` | Run an isolated podman command (pass-through args; auto-installs podman and renders configs first). The podman binary is off-PATH and invoked by absolute path via `aij.podman.env.Podman.cmd`, so aij's Podman never clashes with the system Podman/Docker. e.g. `aij podman ps`, `aij podman images`. |

`aij` with no subcommand prints help. Every invocation initialises core
telemetry and logging via a Typer callback before the command runs.

### Podman bootstrap environment variables

The Python CLI bootstraps Podman from a pinned tarball of statically-linked
binaries (from `mgoltzsche/podman-static`, repackaged by `tools/build-podman`
and staged on a shared tools directory) extracted into `$AIJ_HOME/.local/podman/`. The binaries are
fully static (Alpine/musl) so they work on any Linux kernel regardless of the
host's glibc version — no `sudo apt install podman` is needed on any Ubuntu
LTS. These pins live in the Python code (`aij.podman.env`), not the bash
bootstrap. All have sensible defaults and are overridable via the environment
(useful for CI and tests).

| Variable | Default | Description |
|---|---|---|
| `PODMAN_VERSION` | `5.8.4` | Pinned podman version. The tarball is sourced from `$PODMAN_BIN_DIR/$PODMAN_VERSION/podman-$PODMAN_VERSION-amd64.tar.gz`. |
| `PODMAN_LATEST` | `5.8.4` | Latest known podman version. When `PODMAN_VERSION` differs from this and a reinstall is needed, the CLI warns that the pinned version is behind latest. |
| `PODMAN_BIN_DIR` | `/opt/aij-tools/podman` | Directory holding per-version podman tarballs at `$PODMAN_BIN_DIR/<version>/podman-<version>-amd64.tar.gz` (a shared, world-readable copy on a shared tools directory). |
| `AIJ_HOME` | `$HOME/.local/share/aij` | Path to the aij repo clone; podman is extracted under `$AIJ_HOME/.local/podman/`. Read at call time (same as the bash bootstrap). |

Podman isolation is enforced via an env overlay (`CONTAINERS_*` configs,
separate `XDG_RUNTIME_DIR` at `/run/user/$UID/aij`, `XDG_CONFIG_HOME` under
the prefix, `PATH` with the prefix `bin` prepended) applied on every call
through the `Podman.cmd` chokepoint. Unavoidable host prerequisites (cannot
be bundled): `unprivileged_userns_clone=1`, `newuidmap`/`newgidmap`,
`/etc/subuid`+`/etc/subgid` entries, and `iptables` or `nftables` (for
netavark network setup). See [ADR-005](../adr/ADR-005.md).

### Logging

Logs are written to **stdout** (all levels, including error and warning) by
core (`aij.core.logging`). Formatting is deliberately terse — just the
message, no timestamp, level prefix, or logger name:

| level | emoji | color (tty only) |
|---|---|---|
| info | — | plain |
| error | X | red |
| warning | ! | yellow |
| debug / trace | — | gray |

Color is applied only when stdout is a tty, so piped/captured output stays
plain. Set `AIJ_LOG_LEVEL` to one of `TRACE`, `DEBUG`, `INFO` (default),
`WARNING`, or `ERROR` to control verbosity.

### Telemetry (OpenTelemetry)

Core wires traces, metrics, and logs via OpenTelemetry (`aij.core.telemetry`,
see [ADR-002](../adr/ADR-002.md)). Export is OTLP/HTTP **only**, and only when
an endpoint is configured:

| Variable | Default | Description |
|---|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | _(unset)_ | Base OTLP/HTTP endpoint. When unset, telemetry is recorded in process only and never exported (no console/stdout fallback). |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | _(unset)_ | Per-signal endpoint; overrides the base for traces. `metrics`/`logs` variants behave likewise. |
| `OTEL_SERVICE_NAME` | `aij` / `aij-cli` | Service name on the OTel resource (the CLI uses `aij-cli`). |
| `OTEL_RESOURCE_ATTRIBUTES` | _(unset)_ | Additional resource attributes. |

The Python `aij` logger is bridged to the OTel log signal, so each log record
is also exported (when an endpoint is set) and correlated with the active
trace. With no endpoint, there is no network traffic and no stdout telemetry
fallback — the only stdout output is the human log lines above.
