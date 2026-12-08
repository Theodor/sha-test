# Implementation TODO — `aij up`

> **Status: Done.** All tasks below are implemented and covered by `tools/ci`
> (ruff + pyright + pytest, 151 unit tests) and the bash bootstrap integration
> tests. `./aij up` (default profile `proj`) resolves the profile, renders
> `opencode.json` + `.opencode/` + `kube.yaml`, builds images, and runs
> `podman kube play --network=aij`. Kept as a design record.

The scope below records the original implementation milestone. Current
catalog validation, environment injection and whole-profile lifecycle are
described in the [architecture overview](ARCHITECTURE.md).

Implement `./aij up [PROFILE]` (default profile `proj`) end-to-end: resolve a
profile, render `opencode.json` + `.opencode/` symlinks + `kube.yaml`, build
selected images, and run them in Podman. See `docs/concepts.md` §Rendering
pipeline and ADR-004 for the design.

## Scope

**In scope.** The minimal vertical slice that creates the opencode container:
load catalog → resolve profile → render configs → build images → `podman kube
play` on a shared `aij` network.

**Out of scope (deferred).** ADR-007 diff sync (`aij sync`), `aij down`
(both done later: `down` = `podman kube down`; `sync` = `aij up`, no per-pod diff),
AijEnv env-var injection into pods, image rebuild skipping, `aij check`
catalog validation, `Service`/`hostNetwork` rejection, `aij checkout` git
submodules.

## Layout (per user decisions)

- **`core/catalog`** — profile resolution only: a structured `Selection`
  (the resolved closure categorized by kind) built on the existing
  `aij.catalog.resolver.resolve`.
- **`core/opencode`** (new package) — opencode config rendering:
  `opencode.json` (base + `mcp_$name` merge) and the `.opencode/` relative
  symlink tree.
- **`core/podman`** — `kube.yaml` rendering (concatenate native k8s manifests
  with `${PROJ_HOME}` substitution) and the build/run orchestration
  (`podman build`, `network create`, `kube play`). Stays stdlib + `aij-core`
  only: it accepts plain data (manifest `Path`s, `ImageBuildSpec`s) from the
  CLI and drives everything through the existing `Podman.cmd` chokepoint.
- **CLI `up`** — thin orchestrator: load → resolve → render (opencode + kube)
  → `podman.ensure()` → build → play. Default profile `proj`.

## Tasks

### 1. core/catalog — `aij/catalog/selection.py`
- `Selection` frozen dataclass: `profile: str`, `closure: tuple[str, ...]`,
  `components: dict[str, Component]`, and categorized tuples
  (`pods`, `native_k8s`, `opencode_config: Component | None`,
  `mcp_servers`, `agents`, `skills`, `commands`, `plugins`, `tools`,
  `images`), plus `errors: tuple[str, ...]`.
- `resolve_profile(catalog, profile) -> Selection`: reuse `resolver.resolve`
  for the closure + cycle detection, then categorize by kind/dispatch.
  Validate exactly one `opencode-config` (error if more than one; `None` is
  acceptable — opencode rendering is skipped). Reuses `ResolutionError` /
  `CycleError`.
- Tests: `tests/test_selection.py` — categorization, >1 opencode-config
  error, bare-name default, cycle/unknown propagation.

### 2. core/opencode — new package `aij-opencode`
- `pyproject.toml` (deps `aij-catalog`, `aij-core`; uv_build, module
  `aij.opencode`). Add to root `pyproject.toml` pyright `extraPaths`.
- `aij/opencode/render.py`:
  - `render_opencode(selection, out_dir) -> RenderResult` writes
    `out_dir/opencode.json` and `out_dir/.opencode/`.
  - `opencode.json`: load the selected `opencode-config_$name/opencode.json`
    base; for each `mcp_$name` load its `mcp.json` and merge into the `mcp`
    section under the key derived from `$name`; `json.dump(indent=2)`. With
    no MCP servers, the base is copied verbatim. Always a real file.
  - `.opencode/` tree: relative symlinks via `os.path.relpath`, per kind:
    `agents/<name>.md` → `agent.md`; `skills/<name>` → skill dir;
    `commands/<name>.md` → `command.md` (or `.json`); `plugins/<name>` →
    plugin dir; `tools/<name>.<ext>` → `tool.md`/`tool.ts` (link ext follows
    the source file). Idempotent (rmtree + recreate).
- Tests: `tests/test_render.py` — base copy, mcp merge (synthetic mcp),
  symlink targets/relative paths/categories, idempotent re-render, missing
  base skipped.

### 3. core/podman — `aij/podman/kube.py` (stdlib-only)
- `render_kube_yaml(manifests, proj_home, out) -> Path`: read each manifest
  file as text, strip leading `---` document separators, substitute
  `${PROJ_HOME}` and `$PROJ_HOME` → `str(proj_home)`, join with `---\n`, write
  to `out`.
- `ImageBuildSpec` frozen dataclass (`tag`, `context: Path`).
- `build_images(podman, specs)`: `podman build -t <tag> <context>` for each;
  raise on a non-zero return code.
- `play(podman, kube_yaml, network="aij")`: create the network if missing
  (`network exists` then `network create`), then
  `kube play --network=<network> <kube.yaml>`; raise on failure.
- Tests: `tests/test_kube.py` — substitution + concatenation order;
  build/play invoke the correct `cmd` args via the fake-runner pattern from
  `test_env.py`.

### 4. CLI — implement `up` in `aij/cli/__init__.py`
- Default `profile = profile or "proj"`.
- `podman = Podman()`; `catalog = Catalog.load(podman.proj_home / "components")`.
- `selection = resolve_profile(catalog, profile)` — on `ResolutionError`/
  `CycleError` log and `typer.Exit(1)`.
- `rendered = podman.proj_home / ".local" / "rendered"`; `render_opencode`,
  then `render_kube_yaml`.
- `podman.ensure()`; `build_images`; `play`.
- Add `aij-opencode` to `core/cli/pyproject.toml` (workspace source).

### 5. CLI tests — `core/cli/tests/test_cli.py`
- Remove `"up"` from `_COMMANDS`; switch `test_telemetry_wires_stdout_handler`
  and `test_log_level_env_var` to use `down` (still a stub).
- Add `up` tests via the `fake_podman` fixture + a fake catalog under
  `proj_home/components` (profile_proj, opencode-config, pod_opencode,
  image_opencode, agent_coder): assert exit 0; rendered `kube.yaml`/
  `opencode.json`/`.opencode/agents/coder.md` exist; podman calls contain
  `build -t localhost/opencode`, `network exists aij`,
  `kube play --network aij`. Plus unknown-profile → exit 1.

### 6. Docs
- Update `AGENTS.md`: mark `up` implemented; add `core/opencode` to the
  workspace package list; note `core/podman` gains kube render/build/play
  (still stdlib-only).
- Update `components/todo.md`: mark rendering pipeline, image builds, podman
  runtime, and `aij up` as done.

### 7. Verify
- `tools/ci --fix`, review, fix remaining non-auto-fixed errors.
- `tools/test`.
