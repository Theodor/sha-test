# aij

Tool that configures and runs opencode and other development services in Podman.

## Get started

Call the `aij` launcher from a shared tools directory (default
`/opt/aij-tools/aij`) or run `./aij` from a clone, and follow
instructions. It will either find an existing `$PROJ_HOME` directory
and verify the installation or will advise to initialize a new one.

Then set `LLM_BASE_URL` and `LLM_API_KEY`, call `$PROJ_HOME/aij up`, and
connect to http://127.0.0.1:4096 (user `opencode`; the password is
`$OPENCODE_SERVER_PASSWORD`, or the one aij generated in
`.local/secrets/OPENCODE_SERVER_PASSWORD`). `aij opencode` opens the TUI
against that server; `aij opencode <args>` runs any opencode command in the
pod. Sessions are kept in `.local/opencode-data/`.

`aij checkout ...` will populate `llvm`, `jcomp`, `openjdk`, ... git
submodules.

Everything is configured in `components/`.

> NIT: The directory is wired with
> the containers setup, so most of the changes will be loaded on the fly. But
> persistent services like MCP and other services require `aij sync` to reload.

## Requirements

Running `./aij check` verifies all requirements and prints instructions for
anything missing. See [docs/guide/install.md](docs/guide/install.md) for full
setup and troubleshooting.

## Commands

- `aij init` - Set up the `$PROJ_HOME` directory and verify OS requirements.
- `aij check` - Verify the `$PROJ_HOME` configuration.
- `aij up [PROFILE]` - Spin up podman containers.
- `aij down` - Tear down podman containers.
- `aij sync` - Re-render and reconcile: show what changed and prompt to
  recreate affected pods.
- `aij checkout` - Populate working-directory git submodules.
- `aij opencode [ARGS]` - Open the opencode TUI in the opencode pod, or run an
  opencode command there.
- `aij podman ...` - Run an isolated podman command (auto-installs podman
  first). e.g. `aij podman ps`, `aij podman images`.

## Profiles

- proj (opencode and code-server pods, build environment, the
  OpenJDK/jcomp/llvm repos, project skills and commands)

## Services

- opencode.
- code-server (vscode running as a web server).
- llvm, jcomp and OpenJDK build environment.
- lsp server (optionally, separate from code-server for opencode needs).

## How it works

The `aij` tool maintains the `$PROJ_HOME` working directory, which is a
clone of the configured remote (`AIJ_REMOTE_URL`).

The repository acts as a **component catalog**: every component is a directory
under `components/` named `$kind_$name` (pods, opencode extensions, MCP tool
groups, repositories, build images). A **profile** selects which components are
active for a given task. See [docs/concepts.md](docs/concepts.md) for the full
model.

The directory structure:

- `core/` — python packages (`core/`, `podman/`, `cli/`, `catalog/`,
  `opencode/`), `.gitignore`d `.venv`
- `components/` — the component catalog (`$kind_$name/` directories)
- `aij` - bootstrap shell script

## Implementation details

`aij` is a thin shell bootstrap that ensures local uv is installed (never taken
from the system, always installed independently), passes its configuration, and
runs python code. All things are implemented in python.

The pinned uv binary is copied from the shared tools directory
(`UV_BIN_DIR`, default `/opt/aij-tools/uv`) into
`$PROJ_HOME/.local/bin/uv`. The `aij` script pins a specific `UV_VERSION`; bump
it (and update the share) to upgrade. See `docs/adr/ADR-001.md` for the
architecture.
