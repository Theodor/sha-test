# AGENTS.md

AIJ configures and runs opencode and other dev services in Podman. See
`README.md` for the full vision — much of it is not yet implemented.

## Workspace

uv workspace, Python 3.14. Packages under `core/` and `components/`, sharing
the `aij.*` PEP 420 namespace:

- `core/core` (`aij-core`) — config models, submodules; owns OpenTelemetry and
  stdout logging shared by the CLI.
- `core/podman` (`aij-podman`) — bundled Podman bootstrap and isolation.
  Depends on `aij-core` only for the shared stdout logger (`aij.core.logging`);
  everything else is stdlib. A pinned tarball of statically-linked Podman
  binaries (from `mgoltzsche/podman-static`, repackaged by `tools/build-podman`
  and staged on a shared tools directory) is extracted under `$AIJ_HOME/.local/podman/` on all
  Ubuntu LTS. The binaries are fully static (Alpine/musl) so they work on any
  kernel regardless of the host's glibc version. A single `Podman.cmd`
  chokepoint (a frozen dataclass with an injectable runner) applies an env
  overlay so aij's Podman never clashes with the system Podman/Docker. See
  `docs/adr/ADR-005.md`.
- `core/cli` (`aij-cli`) — the `aij` command. Depends on core, catalog,
  opencode, and podman.
- `core/catalog` (`aij-catalog`) — component discovery, dependency resolution,
  and catalog registry. Scans `components/` for `$kind_$name` directories,
  parses aij-custom objects (pydantic discriminated union on `kind`) and native
  k8s manifests (implicit reference extraction from image/configMap/secret/PVC/
  envFrom/env.valueFrom fields), and resolves the transitive closure with cycle
  detection. `aij.catalog.selection.resolve_profile` categorizes the closure by
  kind (pods, native-k8s manifests, images, opencode components) for the
  rendering pipeline. Depends on `aij-core` (shared logger), `pydantic`, and
  `pyyaml`. See `docs/adr/ADR-004.md`.
- `core/opencode` (`aij-opencode`) — opencode config rendering. Renders the
  selected `opencode-config_$name` base with selected `mcp_$name` server
  fragments merged into `opencode.json`, and the `.opencode/` relative-symlink
  tree (agents/skills/commands/plugins/tools) to `$PROJ_HOME/.aij/rendered/`. Depends on
  `aij-catalog` and `aij-core`. See `docs/adr/ADR-004.md`.
- `components/mcp_<name>/` (`aij-mcp-<name>`) — MCP tool group packages. Each
  defines a FastMCP server with an `mcp.json` fragment that aij merges into the
  rendered `opencode.json`; opencode launches each server directly. See
  `docs/adr/ADR-004.md`.

Catalog errors identify unresolved explicit dependencies, unsupported API versions,
unsupported workload kinds and host networking. Selected errors block startup.

Workspace checks read existing secrets and compare both generated configuration files.
Offline checks skip every HTTP probe, including the local server.

## Commands

```sh
uv sync                 # install workspace + dev deps into .venv
uv run aij              # run the CLI
tools/ci                # full pipeline: tools/check + tools/test
  tools/check             # lint + type-check (use --fix to auto-fix), will run:
    uv run ruff check .     # lint
    uv run ruff format .    # format
    uv run pyright          # type-check (strict)
  tools/test              # run the test suites:
    uv run pytest          #   unit tests (core/*/tests)
    test/integration/local/aij   #   bash bootstrap integration tests
test/integration/cross/run.sh      # maintainer: cross-LTS Docker podman smoke tests
```

## Bootstrap

`$AIJ_HOME` is the aij catalog directory in a Git checkout (including a subtree); `$PROJ_HOME` is the user's workspace, any
directory of repositories, with aij's per-workspace state in `$PROJ_HOME/.aij/`
(`rendered/`, `secrets/`, `opencode-data/` with the sessions, `opencode-state/`).
See `docs/adr/ADR-008.md`. `aij opencode` with only flags adds `--server`.

`aij` (repo root) is a thin bash bootstrap. It ensures `$AIJ_HOME` is a clone
of the remote, re-execs the in-repo copy when invoked from elsewhere (e.g. a
launcher copy on a shared tools directory), bootstraps a pinned uv copied
from `$UV_BIN_DIR/<version>/uv` (default `/opt/aij-tools/uv`) when present,
otherwise downloaded from `$UV_DOWNLOAD_URL` and verified against `$UV_SHA256`
(never system uv/python), and runs the python CLI with
`UV_SYSTEM_CERTS=1 UV_MANAGED_PYTHON=1`. See `docs/adr/ADR-001.md`. The
bootstrap is covered by `test/integration/local/aij` (fake git remote + fake uv
stubs, no network/python needed).

The Python CLI bootstraps Podman from a pinned tarball of statically-linked
binaries (from `mgoltzsche/podman-static`, repackaged by `tools/build-podman`
and staged on a shared tools directory) extracted into `$AIJ_HOME/.local/podman/` on all Ubuntu
LTS. The binaries are fully static (Alpine/musl) so they work on any kernel
regardless of the host's glibc version. See `docs/adr/ADR-005.md`.

Podman isolation: all aij podman state lives under `$AIJ_HOME/.local/podman/`
via `CONTAINERS_*` env vars, a separate `XDG_RUNTIME_DIR`
(`$XDG_RUNTIME_DIR/aij`, else `/run/user/$UID/aij`), and rendered config files; the podman binary is
off-PATH (invoked by absolute path through `aij.podman.env.Podman.cmd`).
Without a staged tarball under `$PODMAN_BIN_DIR`, `aij.podman.fetch` downloads
the pinned upstream release (checksum in `UPSTREAM_SHA256`) and lays it out the
same way. `aij setup` (also run by `aij up`) is the one-step install:
`Podman.setup_host(ask)` gathers the `fix` commands of failed host checks and
runs them in one `sudo sh -c` after one confirmation; then the workspace is
created if missing and unset profile variables are prompted for and saved under
`$PROJ_HOME/.aij/secrets/` (`aij.catalog.env.store_value`).
Unavoidable host prereqs (cannot be bundled): git,
`unprivileged_userns_clone=1`, `newuidmap`/`newgidmap`,
`/etc/subuid`+`/etc/subgid` entries, `iptables` or `nft` (for netavark
network setup; also searched in the sbin dirs), and, where
`apparmor_restrict_unprivileged_userns=1`, an AppArmor profile for aij's
podman binary (checked by `Podman.check_host()`).
`Podman.check_host()` returns `list[CheckResult]` (label, ok, detail,
severity); `check()` logs each with ✅ (SUCCESS level) or ❌ (ERROR level)
and fails on error-severity failures; `ensure()` only warns. `aij check`
prints a link to `docs/guide/install.md` on failure; with a catalog it then
runs the workspace checks of `aij.cli.setup_check` (configuration, agents,
models, gateway, remote MCP servers, repositories, tools, pods; network
requests skipped with `--offline`). A maintainer builds the
tarball once with `tools/build-podman` and stages it on the shared tools directory.

## Conventions

- Strict ruff (curated subset, see `pyproject.toml`) and pyright (`strict`).
  Do not weaken rules without reason.
- `except A, B:` (comma, no parens) is valid Python 3.14: it catches both
  exception types like the parenthesized `except (A, B):` form. ruff and
  pyright accept it; do not rewrite it to add parens.
- No comments unless asked.
- Namespace packages: no `__init__.py` at the `src/aij/` level.
- Tests live in `core/*/tests/` and run via `uv run pytest` (part of
  `tools/test`); test dirs are not packages (`INP001` ignored for them).
- Observability: core owns OpenTelemetry (`aij.core.telemetry`) and stdout
  logging (`aij.core.logging`); the CLI and MCP both call `init_telemetry` so
  they share the setup. Logs go to stdout with levels: SUCCESS (green ✅),
  INFO (plain), WARNING (yellow ⚠️), ERROR (red ❌). OTel export is OTLP/HTTP
  only when an endpoint is set (no console/stdout fallback). See
  `docs/adr/ADR-002.md`.
- Local overrides: `$PROJ_HOME/opencode.local.json` and
  `$PROJ_HOME/proj_env.local.yaml` are merged over the rendered files with
  `aij.core.merge.merge_overrides` (objects merge, `null` removes, `key+`
  appends); `aij.cli.legacy` turns a compiler-agents workspace's edited copies
  into overrides once (`.aij/legacy-checked`). The pod sets
  `OPENCODE_DISABLE_PROJECT_CONFIG=1` and `PROJ_ENV_FILE`. See
  `docs/guide/customize.md`.
- Access rules (`aij.catalog.access`): the opencode pod mounts no host path of
  its own besides its session data; `aij up` adds bind mounts from rules
  (path: read|write|hide) derived from `proj_env.yaml` (repo homes and
  worktrees write, existing tools paths read), the team's
  `pod_opencode/access.yaml` merged with `$PROJ_HOME/access.local.yaml`, and
  aij's own (`$AIJ_HOME` read, `.aij` hidden, `.aij/rendered` read, `.aij/rendered/.opencode` write for OpenCode's service state). It writes
  `.aij/rendered/access.md` and adds it to `instructions`. `aij access` shows
  and edits the rules. The running container's mounts (`podman container
  inspect`, minus the pod's own mounts) are compared with the plan
  (`access.differences`): `aij up` restarts on a difference, `aij access`
  reports it, `aij opencode` warns and offers a restart. `aij config` and
  `aij access` render into a scratch directory, never the live
  `.aij/rendered`. See `docs/guide/access.md`.
- Profiles per workspace (ADR-012): `aij up PROFILE` writes
  `$PROJ_HOME/.aij/profile` (and `profile` in `up.json`); `_pick_profile`
  gives every command the workspace's profile, else `proj`. A profile change
  restarts and removes the old profile's left-over pods.
  `$AIJ_HOME/.local/pods.json` records the workspace and profile of each pod
  aij claims before starting. Starts and stops hold a shared file lock; `up` refuses another workspace's existing pods, `down` skips
  them, `opencode` will not attach to them. `profile_workflow` is the
  team-independent base; `proj_env.yaml.template` lives in the team's
  `opencode-config_*` (one per profile) and `aij.catalog.projenv` writes its
  `repos:` from the selected `repo_*` components. Env components: `aij_opencode`,
  `aij_gateway`, `aij_jira`.
- Startup stages the candidate configuration beside the live render. An unchanged
  start or declined restart preserves its mounted directories and service state.
- Before a restart, `aij up` (unless `--force`) checks whether opencode is in
  use: `GET /api/session/active` on the server (basic auth `opencode` and the
  server password) and the container's `ExecIDs` (attached `aij opencode`).
  If so it asks (default no; no tty: exit 1).
- The CLI is a Typer app. All commands are implemented except `checkout`
  (an exit-1 stub); `sync` is `up` (ADR-009), `down` is `podman kube down`. `aij up` resolves the env vars `aij_$name` components declare
  (`aij.catalog.env`) and substitutes them into `kube.yaml`; `aij opencode`
  runs `opencode` in the opencode pod (`podman exec`), by default its TUI
  against the pod's server. `aij up [PROFILE]` (default `proj`) loads the catalog, resolves the
  profile, renders `opencode.json` + `.opencode/` (via `aij-opencode`) and
  `kube.yaml` (via `aij-podman`), builds selected `image_$name` components, and
  runs `podman kube play --network=aij`. See `docs/adr/ADR-003.md` and
  `docs/adr/ADR-005.md`.
- The repo is a **component catalog**. Every component is a directory under
  `components/` named `$kind_$name` (e.g. `pod_opencode`, `agent_coder`,
  `mcp_build`). Components are discovered by scanning this one directory; there
  are no central registry files. Kind-prefixed identities (`$kind_$name`) are
  reusable across kinds (same `$name` for different `$kind`s is fine).
  Profiles select components via `spec.dependencies` (a list of `$kind_$name`);
  k8s manifests declare structural dependencies implicitly via standard
  reference fields (image, configMap, secret, PVC). Aij resolves the transitive
  closure, renders to `$PROJ_HOME/.aij/rendered/` (concatenated `kube.yaml` for
  `podman kube play`, merged `opencode.json`,
  relative symlinks for `.opencode/`), builds selected `image_$name`
  components, and runs Podman. See `docs/concepts.md` and
  `docs/adr/ADR-004.md`. Component discovery, dependency resolution, and
  profile selection (`aij.catalog.selection.resolve_profile`) are implemented in
  `aij.catalog` (ADR-004/007 foundation); opencode config rendering (`opencode.json`
  + `.opencode/` symlinks) in `aij.opencode`; `kube.yaml` rendering + image builds
  + `podman kube play` in `aij.podman.kube`. `aij ls` lists all components with
  their direct dependencies (pods first).
- uv uses the system/native TLS certificate store (`UV_SYSTEM_CERTS=1`; set
  automatically by `tools/check`). Run `uv sync --system-certs` manually if
  PyPI TLS verification fails.

## Workflow

On every change:

- Run `tools/ci --fix` to auto-fix issues, review the result, and fix all
  remaining non-auto-fixed errors.
- Ensure that functionality is covered by tests.
- Update all relevant docs, including `AGENTS.md`.

## Status

Early scaffold. Done: the thin shell bootstrap (`aij`, see `docs/adr/ADR-001.md`)
and its integration tests; core OpenTelemetry + stdout logging and its unit
tests (`docs/adr/ADR-002.md`); the Typer CLI with `init`/`check`/`podman`/`ls`/`up`
implemented (Podman bootstrap wired via `aij-podman`, catalog listing + profile
resolution via `aij-catalog`, opencode/kube rendering via `aij-opencode`/
`aij-podman`) and the remaining subcommands (`down`/`sync`/`checkout`/`opencode`)
(`checkout` remains an exit-1 stub), telemetry wired per invocation, and unit tests
(`docs/adr/ADR-003.md`); the bundled Podman bootstrap + isolation package
(`core/podman`, `aij-podman`) with unit tests, and the maintainer
`tools/build-podman` download+repackage script (`docs/adr/ADR-005.md`);
`aij.podman.kube` (kube.yaml rendering with `${PROJ_HOME}` substitution, image
builds, `podman network create aij` + `podman kube play --network=aij`); the
Docker-based cross-LTS (20.04, 22.04, 24.04) podman smoke tests
(`test/integration/cross/run.sh`) that exercise the full `./aij podman`
production path inside `--privileged` containers (bundled statically-linked
tarball on all LTS); the component catalog package (`core/catalog`,
`aij-catalog`) with component discovery (scan `components/` for `$kind_$name`
dirs, parse aij-custom objects + native k8s manifests), dependency resolution
(transitive closure + cycle detection, the ADR-004/007 foundation), profile
selection (`aij.catalog.selection.resolve_profile`), and `aij ls` (lists all
components with direct deps, pods first), covered by unit tests
(`docs/adr/ADR-004.md`); the opencode config rendering package (`core/opencode`,
`aij-opencode`) — `opencode.json` (base + `mcp_$name` merge) and the `.opencode/`
relative-symlink tree — covered by unit tests. `aij up [PROFILE]` (default
`proj`) runs the full load→resolve→render→build→play pipeline. Per `README.md`,
forthcoming: `aij check` catalog validation, `aij down`/`sync`, ADR-007
diff-based selective redeploy, MCP tool
group packages (FastMCP servers with `mcp.json` fragments), and git submodule
management (`aij checkout`).
