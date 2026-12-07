# aij

Tool that configures and runs opencode and other development services in Podman.

## From scratch (Ubuntu)

You need `git`, `curl` and a user with `sudo` rights. Everything else is
installed by aij.

```sh
# 1. Get aij (once). Any location works; this clone is $AIJ_HOME.
git clone <aij repository URL> ~/aij
ln -s ~/aij/aij ~/.local/bin/aij     # optional: `aij` on your PATH

# 2. Go to your workspace: the directory holding your repositories.
mkdir -p ~/work && cd ~/work

# 3. Start. The first run installs and configures everything (see below).
aij up                               # server only, for a browser
aij opencode                         # or straight to the TUI
```

The first run asks three things, once:

1. to apply host changes rootless Podman needs (on Ubuntu 24.04 and later an
   AppArmor profile for aij's Podman; on a bare host also packages `uidmap` and
   `iptables` and `/etc/subuid` ranges): one confirmation, then your sudo
   password;
2. `LLM_BASE_URL`, the model endpoint;
3. `LLM_API_KEY`, its key (not shown while typing).

Answers are saved under `~/work/.aij/secrets/`; environment variables with the
same names take precedence. The first run also downloads uv, Podman and the
container's base image, and builds the image, which takes a few minutes. Later
runs start in seconds.

Then open http://127.0.0.1:4096 (user `opencode`, password in
`~/work/.aij/secrets/OPENCODE_SERVER_PASSWORD`) or run `aij opencode`.

What the first run fetches, for networks with restricted access: uv and Podman
from GitHub releases (checksum-pinned; `UV_DOWNLOAD_URL`, `UV_BIN_DIR` and
`PODMAN_BIN_DIR` point elsewhere), the `ubuntu:20.04` image from Docker Hub,
Ubuntu packages and a toolchain PPA, the OpenCode installer from
opencode.ai, and for OpenJDK a Temurin 27 boot JDK (GitHub) and jtreg 8.3
(builds.shipilev.net), both checksum-pinned (build arguments `BOOT_JDK_URL`,
`JTREG_URL` in `components/image_opencode/Containerfile`).

To change models, permissions or build settings for yourself, see
[docs/guide/customize.md](docs/guide/customize.md): you keep only your changes,
in `opencode.local.json` and `proj_env.local.yaml`, and aij merges them over
the team's configuration. People coming from compiler-agents get their local
changes carried over on the first run.

The agents see only the workspace (writable) and the paths you allow, e.g. NFS
read-only: `aij access /nfs/tools read`. See
[docs/guide/access.md](docs/guide/access.md).

Jira: set `JIRA_MCP_URL` (and `JIRA_MCP_AUTH`) to your team's mcp-atlassian
server. Investigation and development agents then read tickets; only the
taskmaster comments, each time after your OK. See
[docs/guide/jira.md](docs/guide/jira.md).

## Get started

Two directories are involved (see [ADR-008](docs/adr/ADR-008.md)):

- `$AIJ_HOME` — aij itself, a clone of its repository. Running `./aij` from a
  clone uses that clone; the launcher on a shared tools directory (default
  `/opt/aij-tools/aij`) uses `~/.local/share/aij`, cloning it on request.
- `$PROJ_HOME` — your workspace: any directory holding your repositories
  (default `~/work`, as in compiler-agents). It is not required to be a git clone. aij keeps its
  per-workspace state in `$PROJ_HOME/.aij/`.

Then, from your workspace, run `aij up` to start opencode's server (for a
browser), or `aij opencode` for the TUI (it starts the server too when needed).
The first run sets everything up (asking for `LLM_BASE_URL` and `LLM_API_KEY`
once, and for one `sudo` if the host needs changes). The server is at
http://127.0.0.1:4096 (user `opencode`; password
`$OPENCODE_SERVER_PASSWORD`, or the one aij generated in
`$PROJ_HOME/.aij/secrets/OPENCODE_SERVER_PASSWORD`); `aij opencode <args>`
runs any opencode command in the pod. Sessions are kept in
`$PROJ_HOME/.aij/opencode-data/`.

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

- `aij setup [PROFILE]` - Install and configure everything the profile needs in
  one go: uv, Podman, host prerequisites (one `sudo` after one confirmation),
  the workspace, and the values the profile asks for. `aij up` runs it too.
- `aij config [opencode|proj-env]` - Show your local overrides and the
  effective configuration.
- `aij access [PATH [read|write|hide|reset]]` - Show or change what the
  agents' pod can see and write (`$PROJ_HOME/access.local.yaml`).
- `aij init` - Install aij's Podman under `$AIJ_HOME` and verify OS requirements.
- `aij check` - Verify the `$AIJ_HOME` installation.
- `aij up [PROFILE]` - Make sure the profile's pods run and opencode serves
  (for a browser or other clients). Pods are restarted only when something they
  depend on changed (rendered config, selected components, image IDs; tracked in
  `$PROJ_HOME/.aij/up.json`), one is not running, the running opencode's
  mounts differ from the access rules, or with `--force`. When a restart would
  interrupt a running session or an attached TUI, it asks first (without a
  terminal it fails); `--force` restarts without asking. It ends
  with one of: up and unchanged since a given time; (re)started, with the
  reason (first start, what changed, which pod was down, forced); or failed,
  naming the step (image build, pod start, opencode server) with the last
  lines of the opencode container's log, exit code 1. Runs setup first when
  anything is missing.
- `aij opencode [ARGS]` - Open opencode's TUI (or run an opencode command) in
  the pod, starting the pods first when they are not running.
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

`$AIJ_HOME` is a clone of the configured remote (`AIJ_REMOTE_URL`); the
workspace `$PROJ_HOME` is independent of it.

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

The pinned uv binary is copied from a shared tools directory
(`UV_BIN_DIR`, default `/opt/aij-tools/uv`) when there is one, otherwise
downloaded from `UV_DOWNLOAD_URL` and checked against `UV_SHA256`, into
`$AIJ_HOME/.local/bin/uv`. The `aij` script pins `UV_VERSION` and its checksum;
bump both to upgrade. See `docs/adr/ADR-001.md` for the
architecture.
