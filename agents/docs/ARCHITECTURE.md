# Architecture

AIJ configures and runs opencode and other development services in Podman.

## Overview

- **`aij` (repo root)** — a thin bash bootstrap. It ensures `$AIJ_HOME` is a
  clone of the remote, re-execs the in-repo copy when invoked from elsewhere
  (e.g. a shared launcher copy), bootstraps a pinned `uv` from a shared tools
  directory (never system uv/python), and runs the Python CLI with
  `UV_SYSTEM_CERTS=1 UV_MANAGED_PYTHON=1`. It contains no business logic.
- **Python workspace** (`core/`) — all real logic, under the `aij.*` PEP 420
  namespace:
  - `aij-core` (`core/core/`) — config models, submodule management; also owns
    OpenTelemetry (`aij.core.telemetry`) and stdout logging (`aij.core.logging`)
    shared by the CLI.
  - `aij-podman` (`core/podman/`) — bundled Podman bootstrap and isolation.
    A pinned tarball of statically-linked Podman binaries (from
    `mgoltzsche/podman-static`, repackaged by `tools/build-podman` and staged
    on a shared tools directory) is extracted under `$AIJ_HOME/.local/podman/` on all Ubuntu LTS.
    The binaries are fully static (Alpine/musl) so they work on any kernel
    regardless of the host's glibc version. A single `Podman.cmd` chokepoint
    (a frozen dataclass with an injectable runner) applies a full env overlay
    so aij's Podman never clashes with the system Podman/Docker. Depends on
    `aij-core` only for the shared stdout logger (`aij.core.logging`);
    everything else is stdlib.
  - `aij-cli` (`core/cli/`) — the `aij` command (Typer). Depends on core and
    podman; `init`/`check`/`podman` bootstrap and run the isolated Podman.
- **Component catalog** (`components/`) — every component is a directory named
  `$kind_$name` (e.g. `pod_opencode`, `agent_coder`, `mcp_build`).
  Profiles select components; aij renders the selected set and runs it in
  Podman. MCP tool group packages, when added, live here as `components/mcp_*`.

## Concepts

The repository acts as a **component catalog**. Every component is discovered
from one place: the `components/` directory, scanned for `$kind_$name`
subdirectories. There are no central registry files. **Profiles** select
components by their `$kind_$name` identity; k8s manifests declare structural
dependencies implicitly via standard reference fields (image, configMap,
secret, PVC). Aij resolves the transitive closure, renders the selected set,
and runs it in Podman via `podman kube play` (attaching pods to a shared `aij`
network so they resolve each other by pod name; see [ADR-006](adr/ADR-006.md)).
See [Concepts](concepts.md) for the full model.

## Decisions

Architecture decisions are recorded as ADRs under `docs/adr/`:

- [ADR-001: Thin shell bootstrap, all logic in Python](adr/ADR-001.md) —
  _Accepted._ Minimal shell, testable, deterministic; a pinned `uv` is
  self-provisioned from a shared tools copy and downloads its own Python; the
  launcher copy is a pure launcher that re-execs the in-repo script.
- [ADR-002: OpenTelemetry and logging](adr/ADR-002.md) — _Accepted._ Core owns
  a single `aij` logger (stdout, minimally colored) bridged to local OTel
  trace/metric/log providers; export is OTLP/HTTP only when an endpoint is
  configured, with no console/stdout fallback.
- [ADR-003: CLI framework — Typer](adr/ADR-003.md) — _Accepted._ The `aij`
  command is a Typer app with the README's seven subcommands as exit-1 stubs;
  a Typer callback wires telemetry on every invocation.
- [ADR-004: Component catalog, rendering, and Podman runtime](adr/ADR-004.md)
  — _Accepted._ One discovery source (`components/$kind_$name/`); kind-prefixed
  identity with reusable names; implicit k8s manifest dependencies (image,
  configMap, secret, PVC reference fields); inline opencode metadata;
  k8s-style pydantic object format (one-file-per-component decomposition);
  a load→resolve→render→build→run pipeline writing to `$PROJ_HOME/.aij/rendered/`
  (concatenated `kube.yaml`, merged `opencode.json`, relative-symlink
  `.opencode/` tree); MCP components as separate opencode-managed servers
  (each `mcp_$name` has an `mcp.json` fragment merged into `opencode.json`);
  native Kubernetes YAML run with `podman kube play`; images as separate
  `image_$name` components.
- [ADR-005: Bundled podman-static on all LTS](adr/ADR-005.md) — _Accepted._
  A pinned tarball of statically-linked Podman 5.8.4 binaries (from
  `mgoltzsche/podman-static`, repackaged by `tools/build-podman`) is extracted
  under `$AIJ_HOME/.local/podman/` on all Ubuntu LTS. The binaries are fully
  static (Alpine/musl) so they work on any kernel regardless of the host's
  glibc version. Isolation via a single `Podman.cmd` chokepoint with an env
  overlay (off-PATH, separate runroot/graphroot/socket). Helpers (conmon, crun,
  netavark, aardvark-dns, pasta, fuse-overlayfs) are all bundled.
- [ADR-006: Cross-pod networking — shared named network with pod-name
  DNS](adr/ADR-006.md) — _Accepted._ One rootless bridge network `aij`,
  created by `aij up` and attached via `--network=aij` to `podman kube play`.
  Pods discover each other by `metadata.name` (pod-name DNS via aardvark-dns), not
  by Kubernetes `Service` (unsupported by `kube play`). `hostNetwork: true` is
  rejected; co-location uses multi-container pods.
- [ADR-007: Selective redeploy — diff-based reconciliation](adr/ADR-007.md) —
  _Accepted, not built; deferred by ADR-009._ `aij sync` re-renders, hashes each object, and compares against
  the previous render (`.hashes.json`). It shows what changed and prompts to
  recreate only the affected pods and their graph dependents (ConfigMap/Secret
  changes cascade to referencing pods). Image digests and running pods are
  queried from podman live state, not from a separate snapshot. `--force` falls
  back to a full `--replace`.

- [ADR-008: Separate the harness (AIJ_HOME) from the workspace
  (PROJ_HOME)](adr/ADR-008.md) — _Accepted._ `$AIJ_HOME` is aij's clone
  (catalog, uv, Podman state); `$PROJ_HOME` is any directory of repositories,
  never required to be a clone, with per-workspace state in
  `$PROJ_HOME/.aij/`. The opencode pod mounts both at their host paths, the
  harness read-only.
- [ADR-009: Restart the whole profile on change; ask only when work would be
  lost](adr/ADR-009.md) — _Accepted._ `aij up` fingerprints what the pods
  depend on (`$PROJ_HOME/.aij/up.json`) and restarts all of the profile's
  pods only when something changed, a pod is down or the access rules
  drifted; it asks first only when opencode has active sessions or attached
  terminals. `aij sync` is `aij up`; `aij down` stops the pods and keeps
  sessions, images and the network.
- [ADR-010: Jira through the team's mcp-atlassian server](adr/ADR-010.md) —
  _Accepted._ A config-only `mcp_atlassian` component connects to the team's
  server (left out while `JIRA_MCP_URL` is unset); all `atlassian_*` tools are
  denied, five agents may read, only the taskmaster may comment, after the
  operator's OK, at two points recorded in `worklog.md` and checked by
  `proj_check_task`. The Jira token's own rights are the hard limit.
- [ADR-011: The compiler team's workflow: routes per task, records checked by
  tools](adr/ADR-011.md) — _Accepted._ The taskmaster picks a route per task
  (research, hotfix, quick, standard, strict) above path and rule floors;
  `proj_check_task` reads the record lines before each step and answers
  BLOCKED; approvals name their authority; project records are written by
  proj tools, not granted by edit permissions; the change map is measured
  from git; findings, receipts, lessons and post-mortems are kept across
  tasks under the team's own file names.
- [ADR-012: Profiles per workspace; a shared workflow base; one source per
  repository](adr/ADR-012.md) — _Accepted._ A workspace remembers its
  profile (`.aij/profile`); pods belong to the workspace that started them
  (`$AIJ_HOME/.local/pods.json`) and are not replaced from another;
  `profile_workflow` is the team-independent base; the team's
  `proj_env.yaml.template` lives in its config component and `repos:` is
  written from `repo_*` components; environment split into `aij_opencode`,
  `aij_gateway`, `aij_jira`.

## References

- Component catalog, profiles, and rendering: [concepts.md](concepts.md)
- CLI commands and telemetry env vars: [reference/cli.md](reference/cli.md)
- Workflow and conventions: [`../../AGENTS.md`](../AGENTS.md)
- Vision and commands: [`../../README.md`](../README.md)
