# Component TODO

Status of components in the catalog. Items here are either skipped,
partially implemented, or have open questions.

## MCP services

`mcp_proj` is the JDK team's proj-tools server (`proj_env()` and
friends), a uv workspace member. Its `mcp.json` fragment starts it with
`uv run --project`; in the opencode pod `UV_PROJECT_ENVIRONMENT` keeps its
venv inside the container, apart from the host's `.venv`.

Open: `proj_env()` reads `proj_env.yaml` (or its bundled template), not
the `repo_$name` components, so the two can disagree (today jcomp's
fastdebug flavor is only in `repo_jcomp`).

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

The pod points opencode at the rendered config file and directory
(`OPENCODE_CONFIG`, `OPENCODE_CONFIG_DIR`) and runs `opencode serve` on
127.0.0.1:4096 (password-protected); `aij opencode` connects to it.
Sessions live in `$PROJ_HOME/.aij/opencode-data/`, OpenCode's state in
`$PROJ_HOME/.aij/opencode-state/`. The harness (`$AIJ_HOME`)
is mounted read-only (ADR-008). Every pod mounts `$PROJ_HOME` at
the same path as on the host, so build outputs that record absolute paths
stay usable outside the containers (or copied to the same path elsewhere).

`image_opencode` pins OpenCode (`OPENCODE_VERSION`, 2.4.3), the version
the agent set is tested against.

### `image_opencode` / `image_proj-build-env`

Both images are based on `ubuntu:20.04` (focal) for binary compatibility
with the build toolchain. The PPA `ubuntu-toolchain-r/test` is used for
gcc-11. On newer base images, this may not be needed.

### `aij_*` environment components

`aij up` reads the variables the selected `aij_*` components declare
(`aij_opencode`: `OPENCODE_SERVER_PASSWORD`; `aij_gateway`: `LLM_BASE_URL`,
`LLM_API_KEY`; `aij_jira`: the Jira variables) from the environment and puts
them into `kube.yaml` (mode 0600). A `generate: true` variable that is unset
gets a random value, kept in `$PROJ_HOME/.aij/secrets/`. A missing required variable
stops `aij up` with its `obtain` hint. Declarations targeting `pod_opencode` add string environment values to its
OpenCode container. Explicit container entries take precedence. Other pod
manifests can reference resolved values with `${VAR}`.
