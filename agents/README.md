# aij

Tool that configures and runs opencode and other development services in Podman.

## From scratch (Ubuntu)

You need `git`, `curl` and a user with `sudo` rights. Everything else is
installed by aij.

```sh
# 1. Get aij (once). Any location works; this clone is $AIJ_HOME.
git clone <aij repository URL> ~/aij
ln -s ~/aij/aij ~/.local/bin/aij     # optional: `aij` on your PATH

# 2. Make the workspace and put the repositories in it, under these names.
mkdir -p ~/work && cd ~/work
git clone <llvm URL> llvm
git clone <jcomp URL> jcomp
git clone <openjdk URL> openjdk

# 3. Start. The first run installs and configures everything (see below).
aij opencode                         # the TUI (starts the server first)
```

In a checkout that packages aij under `agents/`, run `./agents/aij opencode`
from the repository root or symlink that launcher onto your PATH.

`aij up` starts only the server, for a browser. Clone the repositories
yourself: `aij checkout` is not implemented yet. For a workspace other
than `~/work`, set `PROJ_HOME` to it (aij does not go by the current
directory).

To check what the host needs before starting containers, run
`aij check --offline` (or `./agents/aij check --offline` in the packaged
checkout). It checks local prerequisites and configuration and skips HTTP
probes. On a fresh machine, a missing prerequisite or Podman installation
can produce exit code 1. For example, missing `newuidmap` or `newgidmap`
comes with the package command `sudo apt install uidmap`. Run `aij setup`
in a host terminal to review and apply the proposed fixes with sudo.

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

The server is at http://127.0.0.1:4096 (user `opencode`, password in
`~/work/.aij/secrets/OPENCODE_SERVER_PASSWORD`).

What the first run fetches, for networks with restricted access: uv and Podman
from GitHub releases (checksum-pinned; `UV_DOWNLOAD_URL`, `UV_BIN_DIR` and
`PODMAN_BIN_DIR` point elsewhere), the `ubuntu:20.04` image from Docker Hub,
Ubuntu packages and a toolchain PPA, the OpenCode installer from
opencode.ai, and for OpenJDK a Temurin 27 boot JDK (GitHub) and jtreg 8.3
(builds.shipilev.net), both checksum-pinned (build arguments `BOOT_JDK_URL`,
`JTREG_URL` in `components/image_opencode/Containerfile`).

Optional, before or after the first run:

- **Jira**: set `JIRA_MCP_URL` (and `JIRA_MCP_AUTH`) to your team's
  mcp-atlassian server, then `aij up`. Investigation and development agents
  read tickets; only the taskmaster comments, each time after your OK
  ([docs/guide/jira.md](docs/guide/jira.md)).
- **Your own settings** (model, permissions, builds):
  [docs/guide/customize.md](docs/guide/customize.md). You keep only your
  changes, in `opencode.local.json` and `proj_env.local.yaml`; aij merges them
  over the team's configuration. People coming from compiler-agents get their
  local changes carried over on the first run.
- **What the agents may see**: the workspace (writable) and the paths you
  allow, e.g. NFS read-only: `aij access /nfs/tools read`
  ([docs/guide/access.md](docs/guide/access.md)).

Setting up on the team's network: [docs/guide/team-environment.md](docs/guide/team-environment.md).

## Your first task

`aij opencode` opens the TUI with the **taskmaster**, the team lead. Describe
the task in your own words, or give a Jira key. Then:

1. The taskmaster creates `~/work/tasks/<task>/` with `plan.md` and
   `worklog.md`, and chooses a route by possible harm: quick, standard or
   strict for a change; research for a question; hotfix when something is
   broken for others now. It says why; you can ask for another route.
2. It sends a bug to the **investigator** first and, on the standard and
   strict routes, the design to the **architect** and the **censor**.
3. **It stops for your approval before any code.** Answer in your own words;
   it records them (`USER-APPROVED — user: "…"`). Nothing is approved on your
   behalf.
4. The **developer** builds and commits each part; the **reviewer** and the
   **censor** review it, and the **tester** tests it.
5. The final report lists what changed, who approved, every acceptance
   criterion with its evidence, follow-ups and open gaps. The same receipt is
   appended to `worklog.md`. Agents cannot push or merge: you do.

Between tasks, when it is due, the taskmaster offers `/process-review`:
proposals from the agents' friction notes, which you decide.

## Day to day

```sh
aij opencode        # the TUI; starts the server when it is not running
aij up              # restart only if something changed, and say what
aij down            # stop (asks first when a session is running)
aij config          # your local overrides and the effective configuration
aij check           # is everything set up and running? what to fix
```

Sessions, settings and secrets stay in `~/work/.aij/` across `aij down` and
restarts.

## Sessions

OpenCode keeps every session of a workspace in one database,
`~/work/.aij/opencode-data/opencode.db`; its TUI state (prompt history) is in
`~/work/.aij/opencode-state/`. Both are on your machine, not in the
container, so they survive restarts, `aij down`, image rebuilds and aij
updates. The agents cannot see them (`.aij` is hidden from them).

```sh
aij opencode                      # the TUI; its session list has the old sessions
aij opencode --continue           # continue the last session
aij opencode --session <id>       # continue that session
aij opencode session list         # list them (ids, titles)
```

- **One database per workspace**, shared by its profiles. A session records
  its agent and model, not the profile: to continue a session of another
  profile, start that profile first (`aij up <profile>`).
- **Another workspace** has its own database. To move a session, export it
  into the other workspace, then import it there (the container sees only
  its own workspace): `aij opencode session export <id> > ~/other/s.json`,
  then with `PROJ_HOME=~/other`: `aij opencode session import s.json`.
  (OpenCode 2.4.3's commands; not yet tried under aij.)
- **Sessions from before aij** (compiler-agents, OpenCode 1.x, in
  `~/.local/share/opencode`) are not carried over. The task files in
  `~/work/tasks/` are, so a task's record survives where its chat does not.
- **Back up** with opencode stopped (`aij down`), then copy
  `~/work/.aij/opencode-data/`: a copy of the live database may be broken.

## When the first start fails

`aij up` ends with what failed (host setup, image build, pod start, opencode
server) and the last lines of the opencode container's log; the full log is
`aij podman logs opencode-opencode`. Then:

- `aij check` checks the installation, the configuration, the model gateway,
  Jira, the repositories and the pods, and says how to fix each problem.
- A wrong model endpoint or key: export the right `LLM_BASE_URL` /
  `LLM_API_KEY` (they take precedence over the saved ones), or delete the file
  of the same name under `~/work/.aij/secrets/` and run `aij up` to be asked
  again.
- The TUI shows only OpenCode's own agents (`build`, `plan`) and no
  taskmaster: the configuration did not load; `aij config opencode` shows it.
- To start clean: `aij down`, then `aij up --force`.

## Requirements

Running `./aij check` verifies all requirements and prints instructions for
anything missing. See [docs/guide/install.md](docs/guide/install.md) for full
setup and troubleshooting.

Two directories are involved ([ADR-008](docs/adr/ADR-008.md)): `$AIJ_HOME`,
aij itself (the clone `./aij` runs from; the shared launcher
`/opt/aij-tools/aij` uses `~/.local/share/aij`), and `$PROJ_HOME`, your
workspace (default `~/work`), which holds aij's state in `.aij/`.

## Commands

- `aij setup [PROFILE]` - Install and configure everything the profile needs in
  one go: uv, Podman, host prerequisites (one `sudo` after one confirmation),
  the workspace, and the values the profile asks for. `aij up` runs it too.
- `aij up [PROFILE] [--force]` - Make sure the profile's pods run and opencode
  serves (for a browser or other clients). Pods are restarted only when
  something they depend on changed (rendered config, selected components,
  image IDs; tracked in `$PROJ_HOME/.aij/up.json`), one is not running, the
  running opencode's mounts differ from the access rules, or with `--force`.
  When a restart would interrupt a running session or an attached TUI, it asks
  first (without a terminal it refuses); `--force` restarts without asking. It
  ends with one of: up and unchanged since a given time; (re)started, with the
  reason; or failed, naming the step, with the last lines of the opencode
  container's log, exit code 1. Runs setup first when anything is missing.
- `aij sync [PROFILE] [--force]` - The same as `aij up`.
- `aij opencode [ARGS]` - Open opencode's TUI in the pod, or run an opencode
  command there (`aij opencode run …`), starting the pods first when they are
  not running.
- `aij down [--force]` - Stop and remove the workspace's pods. Asks first when
  a session is running or a TUI is attached; keeps `$PROJ_HOME/.aij`, the
  images and the network.
- `aij config [opencode|proj-env]` - Show your local overrides and the
  effective configuration.
- `aij access [PATH [read|write|hide|reset]]` - Show or change what the
  agents' pod can see and write (`$PROJ_HOME/access.local.yaml`).
- `aij init` - Install aij's Podman under `$AIJ_HOME` and verify OS requirements.
- `aij check` - Verify the `$AIJ_HOME` installation.
- `aij podman ...` - Run aij's own Podman, e.g. `aij podman ps`,
  `aij podman logs opencode-opencode`.
- `aij checkout` - Not implemented yet; clone the repositories by hand (see
  above).

## Profiles

- `proj` (the default): the JDK team's eight agents (taskmaster,
  investigator, architect, censor, developer, reviewer, tester,
  perf-analyst), their skills and commands, the LLVM, jcomp and OpenJDK
  repositories and, when configured, Jira, on top of `workflow`. One
  opencode pod whose image also builds the three. A code-server pod and a
  separate build pod exist as components but are not started.
- `workflow`: the team-independent part every team's profile includes
  (records checks, routes, findings, the worklog tool). Not run on its own.

`aij up <profile>` starts a profile and the workspace remembers it: later
commands without a profile use it. One machine runs one workspace's pods at
a time; `aij up` in a second workspace says which one runs and how to stop
it. A new team's profile: [ADR-012](docs/adr/ADR-012.md).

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
