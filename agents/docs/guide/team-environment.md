# Setting up in the team's environment

A checklist for moving this aij to a machine on the team's network, with
or without compiler-agents already set up there. Each item says what to
set and where; details are in the linked guides.

After any step, `aij check` shows where you are: the installation, then the
configuration, model references, the model gateway, Jira, the
repositories, tools and the pods, each with ✅, ⚠️ or ❌ and, for a problem,
how to fix it. It changes nothing; `aij check --offline` skips the requests
to the gateway and Jira.

## 0. Have these ready

| What | Used for | Where it goes |
|---|---|---|
| The aij bundle and its `.sha256` | aij itself | step 1 |
| The model gateway's URL (ending in `/v1`) and API key | the agents' model | step 3 |
| The gateway's model names, if not `coder-sota` / `multimodal-sota` | the agents' model | step 5 |
| Clone URLs of `llvm`, `jcomp`, `openjdk` | the workspace | step 2 |
| Mirrors or a proxy, if GitHub, Docker Hub or opencode.ai is blocked | the first start | step 4 |
| mcp-atlassian URL and a Jira personal access token (optional) | Jira | step 6 |
| sudo on the machine, once | rootless Podman's host setup | step 4 |

## 1. Get aij from the bundle

```sh
sha256sum -c glink-aij-pdlc-<commit>.bundle.sha256
git clone -b pdlc glink-aij-pdlc-<commit>.bundle ~/aij
ln -s ~/aij/aij ~/.local/bin/aij      # optional: `aij` on your PATH
```

Already have a clone from an earlier bundle: in it,
`git fetch <new bundle> pdlc:pdlc` (with `pdlc` not checked out) or
`git pull <new bundle> pdlc`.

Check: `aij --help` lists `check`, `setup`, `up`, `opencode`.

## 2. The workspace

The workspace is `~/work` unless `PROJ_HOME` says otherwise (set it in your
shell profile; aij does not use the current directory).

```sh
mkdir -p ~/work && cd ~/work
git clone <llvm URL> llvm
git clone <jcomp URL> jcomp
git clone <openjdk URL> openjdk
```

An existing compiler-agents workspace can be used as it is: point
`PROJ_HOME` at it. Its `opencode.json` and `proj_env.yaml` are no longer
used; the first `aij up` finds your changes in them (item 5).

Repositories elsewhere, other branch names: item 5 (`repos:`).

## 3. Model gateway

The first `aij up` or `aij opencode` asks for `LLM_BASE_URL` and
`LLM_API_KEY` and saves them in `~/work/.aij/secrets/` (mode 0600).
Exported variables of the same names win over the saved ones.

To change them later: delete the file of that name in
`~/work/.aij/secrets/`, then `aij up` asks again.

## 4. First start

```sh
aij opencode
```

It asks once to set up the host for rootless Podman (sudo), then downloads
uv, Podman and the base image and builds the image (minutes).

Restricted network, before the first start:

- uv and Podman: `UV_DOWNLOAD_URL`, `UV_BIN_DIR`, `PODMAN_BIN_DIR`
  (README, Requirements).
- Base image, OpenCode installer, boot JDK, jtreg: in
  `~/aij/components/image_opencode/Containerfile` (`FROM`, the `opencode.ai`
  install line, `BOOT_JDK_URL` / `JTREG_URL` with their SHA-256). Edits there
  are local changes to the aij clone: commit them on a branch of your own.
- A proxy: aij passes none to the build; set it in Podman's
  `containers.conf` or the Containerfile.

Check: `aij check` ends with `all checks passed` (a ⚠️ does not fail it);
the TUI shows the **taskmaster**. If it shows only `build` and `plan`, the
configuration did not load: `aij check` names the problem, and README "When
the first start fails".

## 5. Your own settings

Only your changes, in your workspace; aij merges them over the team's on
every `aij up` ([customize.md](customize.md)).

- `~/work/opencode.local.json`: model names, an agent on another model,
  more allowed commands, Jira posting. Example, a gateway with other model
  names: `"model"` plus the model under `"providers"` (customize.md).
- `~/work/proj_env.local.yaml`:
  - `repos.<name>.home` / `default_branch` if they differ from
    `~/work/<name>` / `main` (`master` for openjdk);
  - `tools.boot_jdk` / `tools.jtreg` for the team's own (e.g. NFS) builds;
  - `defaults.build_concurrency` for the machine's cores;
  - `process.standard_paths` / `strict_paths`: the risky paths, when the
    team has named them (e.g. `llvm/lib/Target/**`, using the configured repository key
    and path from the Git root). Replace checkout-directory prefixes in older
    rules with their repository keys when upgrading.
- `~/work/access.local.yaml`, or `aij access <path> read`: paths outside the
  workspace the agents must see, e.g. NFS tools ([access.md](access.md)).

Coming from compiler-agents: the first `aij up` offers your `proj_env.yaml`
changes as `proj_env.local.yaml`, and shows your `opencode.json` changes
for you to move into `opencode.local.json` by hand (the format changed with
OpenCode 2.x).

Check: `aij check` (configuration: your overrides; models; repositories;
tools). After a change it warns that the running opencode has the old
configuration until `aij up`.

## 6. Jira (optional)

Store the two values as files, so every `aij up` sees them:

```sh
cd ~/work/.aij/secrets
printf '%s\n' 'https://<your mcp-atlassian>/mcp' > JIRA_MCP_URL
printf '%s\n' 'Token <personal access token>' > JIRA_MCP_AUTH
chmod 600 JIRA_MCP_URL JIRA_MCP_AUTH
aij up
```

(Exported variables work too, but only while they are set in the shell
that runs `aij up`: an `aij up` without them drops Jira and restarts.)

Prefer a token whose Jira account may only read, or read and comment: it is
the only hard limit ([jira.md](jira.md)). Posting is off unless you OK each
comment; turn it off completely in `opencode.local.json`.

Check: `aij check` sends the server one `initialize` request: `MCP
atlassian: … answers`, or refused (the token) or unreachable (the URL).
Then ask the taskmaster to read a ticket by key.

## 7. Check, then a first task

`aij check` with no ❌.

Then in the TUI, give the taskmaster a small, known task (README "Your first
task"). It should pick a route and say why, create `~/work/tasks/<task>/`,
and stop for your approval before any code.

## What is not there yet

- `aij checkout`: clone the repositories by hand (step 2).
- Real Podman and the team's Jira server were not available where this was
  built; the first run there is their first real test. Note what fails and
  where it stopped (`aij up` prints the step and the log's last lines).
