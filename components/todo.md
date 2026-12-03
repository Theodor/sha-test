# Component TODO

Status of components in the catalog. Items here are either skipped,
partially implemented, or have open questions.

## MCP services — skipped (per request)

All `mcp_$name` components are skipped for now. They are commented out
in profiles. When implemented, each gets an `mcp.json` fragment (and a
`pyproject.toml` for Python FastMCP servers) merged into the rendered
`opencode.json`.

### From kdco-workspace

| Component       | Source     | Notes                                                    |
| --------------- | ---------- | -------------------------------------------------------- |
| `mcp_context7`  | context7   | External remote server (`https://mcp.context7.com/mcp`). `mcp.json` only. |
| `mcp_exa`       | exa        | External remote server (`https://mcp.exa.ai/mcp`). `mcp.json` only. |
| `mcp_gh-grep`   | gh_grep    | External remote server (`https://mcp.grep.app`). `mcp.json` only. |

## Implemented — aij rendering pipeline

The following features from `docs/concepts.md`, ADR-004, ADR-006 are now
implemented in the Python CLI (`aij up [PROFILE]`, default `proj`):

- **Component discovery** (`aij.catalog`): scanning `components/`,
  parsing each component's files, building the registry — **done**.
- **Profile resolution**: walking `spec.dependencies` + k8s manifest
  reference fields recursively, detecting cycles, collecting the
  transitive closure — **done** (the ADR-004/007 foundation).
- **Profile selection** (`aij.catalog.selection.resolve_profile`):
  categorizing the closure by kind (pods, native-k8s manifests, images,
  opencode components) — **done**.
- **Opencode config rendering** (`aij.opencode`): `opencode.json`
  (base + `mcp_$name` merge) and the `.opencode/` relative-symlink tree
  (agents/skills/commands/plugins/tools) — **done**.
- **Kube rendering** (`aij.podman.kube`): concatenating native-k8s
  manifests into `kube.yaml` with `${PROJ_HOME}` substitution — **done**.
- **Image builds**: `podman build` for selected `image_$name` components —
  **done**.
- **Podman runtime**: `podman network create aij`, `podman kube play
  --network=aij` — **done**.
- **`aij up`**: the full load→resolve→render→build→play pipeline — **done**.
- **Templating** (D3): `${PROJ_HOME}` substitution on kube.yaml hostPaths —
  **done** (PROJ_HOME only; broader env-var expansion is future work).

## Not yet implemented — aij rendering pipeline

The following features are designed (see `docs/concepts.md`, ADR-004,
ADR-006, ADR-007) but not yet implemented in the Python CLI:

- **`aij check`**: catalog validation (parse, schema, reference
  resolution, no cycles, MCP config, pod images, native k8s kinds,
  host networking, file existence, symlink integrity).
- **`aij down`/`sync`**: teardown and ADR-007 diff-based selective redeploy.
- **AijEnv env-var injection** into pods.
- **`aij checkout`**: git submodule management for `repo_$name` components.
- **MCP tool group packages** (FastMCP servers with `mcp.json` fragments) —
  see the MCP section above.

## Partially implemented — components with caveats

### `pod_opencode`

The pod manifest is a real k8s Pod YAML, but the opencode image
(`image_opencode`) does not install opencode from a pinned version —
it uses `curl -fsSL https://opencode.ai/install | bash` which fetches
the latest release at build time. A pinned version should be specified
for reproducibility.

### `image_opencode` / `image_proj-build-env`

Both images are based on `ubuntu:20.04` (focal) for binary compatibility
with the build toolchain. The PPA `ubuntu-toolchain-r/test` is used for
gcc-11. On newer base images, this may not be needed.

### `aij_env`

The `aij_env` component declares required env vars but the
`aij_` kind is not yet a registered aij-custom kind in the pydantic
discriminated union. It will be rejected by `aij check` until the kind
is registered.

### Plugin `kdco-primitives` duplication

Each `opencode-plugin_*` component includes a copy of the
`kdco-primitives/` shared TypeScript modules. This is intentional —
each aij component is self-contained — but means updates to
kdco-primitives must be applied to all four copies. A future
`opencode-plugin_kdco-primitives` component with adjusted import paths
could eliminate the duplication.

### Agent `plan` and `build`

These agents are built-in opencode primary agents. The `agent_plan`
and `agent_build` components were created from the kdco-workspace
`opencode.jsonc` configuration (permission overrides + inline prompt
for `build`), not from standalone `.md` files. The actual kdco-workspace
source configures these agents inline in the opencode config rather
than as separate agent definition files.
