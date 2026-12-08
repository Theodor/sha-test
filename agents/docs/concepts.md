# Concepts

AIJ is a **catalog**: the repository holds every available pod, opencode
extension, MCP tool group, git repository, and build image as an individually
selectable **component**. Every component lives in its own directory under
`components/`, named `$kind_$name`.

A **profile** selects which components are active for a given task. AIJ resolves
the full transitive closure, renders the selected set into concrete
configuration (a concatenated Kubernetes YAML file for Podman, an
`opencode.json` containing the selected MCP servers, and a symlinked
`.opencode/` file tree), builds any required images, and runs it in Podman.

## Component discovery

There is exactly **one** discovery mechanism: scanning the `components/`
directory for subdirectories matching the pattern `$kind_$name`. There are no
central registry files, no multi-document catalogs, no separate config files
that list components. The filesystem is the catalog.

### The kind-prefix convention

A component directory name splits at the **first underscore**: the part before
is the kind, the part after is the name.

```
components/pod_opencode/      kind=pod    name=opencode
components/agent_coder/  kind=agent  name=coder
components/image_llvm/        kind=image  name=llvm
```

The name may contain hyphens, underscores, and dots (`coder`, `llvm`,
`context7`). No kind contains an underscore — this keeps the split unambiguous.
The full directory name (`$kind_$name`) is the component's **identity** and the
string used everywhere a component is referenced.

Because the kind is part of the identity, the same `$name` may be reused across
different kinds: `image_llvm`, `pod_llvm`, and `repo_llvm` are three distinct
components that coexist without conflict.

### Kind taxonomy

Each kind maps to a dispatch path — what aij does with it when it is selected.

| Kind            | Files in the directory                      | Dispatch                                          |
| --------------- | ------------------------------------------ | ------------------------------------------------- |
| `profile_$name` | `profile.yaml` (aij `kind: Profile`)       | Selection DAG entry point                         |
| `repo_$name`    | `repo.yaml` (aij `kind: Repository`)        | Git submodule via `aij checkout`                  |
| `image_$name`   | `Containerfile` (+ optional `image.yaml`)   | `podman build` before `podman kube play`           |
| `pod_$name`     | `pod.yaml` (native k8s Pod + related objects) | Passed through to `podman kube play`           |
| `opencode-config_$name`| `opencode.json` (opencode config fragment) | Base of the rendered `opencode.json`             |
| `agent_$name`   | `agent.md` (frontmatter + prompt) and/or `agent.json` | Symlink into `.opencode/agents/`       |
| `skill_$name`   | `SKILL.md` (+ resources)                   | Symlink into `.opencode/skills/`                  |
| `command_$name` | `command.md` or `command.json`             | Symlink into `.opencode/commands/`               |
| `opencode-plugin_$name`  | `package.json` (+ `server.ts`, `tui.tsx`, …) | Symlink into `.opencode/plugins/`                 |
| `tool_$name`    | `tool.ts` (+ optional `tool.json`)         | Symlink into `.opencode/tools/`                   |
| `mcp_$name`     | `mcp.json` (+ optional `pyproject.toml`)   | Merged into `opencode.json` `mcp` section          |

### Extensibility

New kinds follow the same convention without changing the discovery
mechanism:

- **Native Kubernetes kinds** (`configmap_$name`, `pvc_$name`, `secret_$name`,
  `deployment_$name`, `daemonset_$name`, `job_$name`, …) — a directory with a
  k8s YAML manifest. Selected ones concatenate into the rendered `kube.yaml`
  unchanged. AIJ just loads selected objects. `podman kube play` supports only
  `Pod`, `Deployment`, `PersistentVolumeClaim`, `ConfigMap`, `Secret`,
  `DaemonSet`, and `Job`; `Service` and `NetworkPolicy` are **not** supported
  and `aij check` rejects them. See [ADR-006](adr/ADR-006.md) for why aij uses
  pod-name DNS instead of Services.
- **AIJ custom kinds** — new pydantic models registered in the discriminated
  union (see [ADR-004](adr/ADR-004.md)).

### Opencode component metadata

Opencode components that need configuration beyond their file content declare
it **inline** — no separate central config file. An agent's config lives in the
YAML frontmatter of its `agent.md`, or in a sibling `agent.json`. A command's
config lives in `command.json` or `command.md` frontmatter. This keeps each
component self-contained: one directory, one component, all of its metadata.

### MCP components

An `mcp_$name` directory holds a single MCP server that opencode connects to
directly. Every `mcp_$name` supplies an `mcp.json` object fragment — a single entry from
opencode's `mcp` config section. The profile selects it; aij merges it into
the rendered `opencode.json` `mcp` section so opencode launches and manages
the server itself (e.g. a remote server like `context7`, or a local stdio
tool group).

A tool group (a Python package defining a FastMCP server) additionally has a
`pyproject.toml` with a console-script entry point; its `mcp.json` references
that entry point so opencode runs it as a stdio subprocess. An external
server has only `mcp.json`. Both shapes use the same rendering path: aij
merges `mcp.json` entries into `opencode.json`.

## Dependencies

### Profile dependencies

A profile selects components by listing their identities (`$kind_$name`) in
`spec.dependencies`:

```yaml
# components/profile_dev/profile.yaml
apiVersion: aij/v1
kind: Profile
metadata:
  name: dev
spec:
  dependencies:
    - profile_jdk          # another profile (recursed)
    - pod_opencode         # pod (k8s manifest)
    - pod_llvm             # pod (k8s manifest)
    - agent_coder          # opencode agent (config + file)
    - skill_llvm-build     # opencode skill (file)
    - mcp_build            # MCP tool group (Python package)
    - mcp_context7         # MCP server (external)
    - opencode-config_compiler  # base OpenCode config
    - repo_llvm            # git submodule
```

Each entry is a direct lookup — there is no priority order, no fallback chain.

The catalog's profiles: `profile_workflow`, the team-independent base
(records checks, routes, the worklog tool; not run on its own), and
`profile_proj`, the JDK team's, which includes it. A team's profile
carries its `opencode-config_<team>` with the team's
`proj_env.yaml.template` (exactly one per profile), its `repo_*`
components (aij writes the `repos:` section of `proj_env.yaml` from them),
and its `aij_*` environment components. `aij up <profile>` records the
workspace's profile in `.aij/profile`; commands without a profile use it.
See [ADR-012](adr/ADR-012.md).
`pod_opencode` is a pod because the prefix says so; `agent_coder` is an
agent because the prefix says so.

### Implicit dependencies

Kubernetes manifests declare their structural dependencies implicitly through
standard reference fields. AIJ parses these to build the dependency graph — no
separate annotation is needed:

| Manifest field | Implied component |
| -------------- | ----------------- |
| `containers[].image: localhost/$name` | `image_$name` |
| `volumes[].configMap.name` | `configmap_$name` |
| `volumes[].secret.secretName` | `secret_$name` |
| `volumes[].persistentVolumeClaim.claimName` | `pvc_$name` |
| `envFrom[].configMapRef.name` | `configmap_$name` |
| `envFrom[].secretRef.name` | `secret_$name` |
| `env[].valueFrom.configMapKeyRef.name` | `configmap_$name` |
| `env[].valueFrom.secretKeyRef.name` | `secret_$name` |

A reference creates an edge only when the referenced name matches a component
in the catalog. An `image:` field pointing at `docker.io/library/nginx`
does not create an `image_$name` edge; `localhost/llvm` does.

```yaml
# components/pod_llvm/pod.yaml — no annotation needed
apiVersion: v1
kind: Pod
metadata:
  name: llvm
spec:
  containers:
    - name: llvm
      image: localhost/llvm          # → image_llvm (implicit)
  volumes:
    - name: env
      configMap:
        name: llvm-env               # → configmap_llvm-env (implicit)
```

This lets a pod pull in the images, configmaps, and secrets it needs without
the profile listing every leaf — and without a second dependency syntax that
can drift from the manifest.

### Resolution

Starting from the requested profile, aij walks dependencies recursively:

1. Read the profile's `spec.dependencies`.
2. For each component, add it to the selected set.
3. If the component is a profile, recurse into its `spec.dependencies`.
4. If the component is a k8s manifest, parse its reference fields (image,
   configMap, secret, PVC, envFrom, env.valueFrom) and recurse into any
   referenced components that exist in the catalog.
5. Detect cycles anywhere in the graph → error.
6. The result is the transitive closure of all selected components.

### Dependency DAG

Profiles can include other profiles, and k8s manifests reference other
components implicitly via standard fields. Together these form a directed
acyclic graph. AIJ detects cycles and rejects them.

## Rendering pipeline

`aij up PROFILE` runs the following pipeline. Run again, it re-renders,
says what changed, and restarts the pods only when something they depend on
changed (asking first when that would interrupt a session); `aij sync` is the
same command. Restarting only the affected pods and their dependents
([ADR-007](adr/ADR-007.md)) is not built: today a change restarts all of the
profile's pods ([ADR-009](adr/ADR-009.md)). `aij check` runs the pipeline in a dry-run validation mode.

```
1. LOAD
   Scan the components/ directory for $kind_$name subdirectories.
   Parse each component's files in their native format.

2. REGISTRY
   Build a registry keyed by $kind_$name. Uniqueness is enforced by the
   filesystem — one directory per component.

3. RESOLVE
   Starting from the requested profile, walk spec.dependencies and each
   k8s manifest's reference fields (image, configMap, secret, PVC, envFrom,
   env.valueFrom) recursively. Detect cycles. Collect the transitive closure.

4. RENDER  →  .aij/rendered/
   ┌─ kube.yaml ──────────── real file
    │  Concatenation of all selected native-k8s manifests (pods, configmaps,
    │  PVCs, secrets, …). Passed to `podman kube play`.
    │
    ├─ opencode.json ──────── real file
     │  The selected opencode-config_$name base config with selected mcp_$name server
    │  entries merged into the mcp section. Always a real file (not a symlink)
    │  so the merge is explicit and the behavior is uniform regardless of
    │  whether MCP servers are selected.
    │
    └─ .opencode/ ──────────── relative symlinks to source files
      agents/<name>.md     → ../../../../components/agent_$name/agent.md
      skills/<name>        → ../../../../components/skill_$name     (directory)
      plugins/<name>    → ../../../../components/opencode-plugin_$name     (directory)
      tools/<name>.ts      → ../../../../components/tool_$name/tool.ts
      commands/<name>.md   → ../../../../components/command_$name/command.md

5. BUILD
   For each selected image_$name, run `podman build` to produce the
   container image.

 6. RUN
    podman network create aij   # idempotent
    podman kube play --network=aij .aij/rendered/kube.yaml
```

### Networking

Pods discover and reach each other by **pod name** on a single shared
network. There are no Kubernetes `Service` objects (unsupported by `podman kube
play`); cross-pod name resolution comes from the DNS plugin (dnsname on
Podman 3.x, aardvark-dns on Podman 4.x+) on a user-defined
named network. See [ADR-006](adr/ADR-006.md) for the full decision.

- **One network: `aij`.** `aij up` creates it (`podman network create aij`,
  idempotent); every `podman kube play` passes `--network=aij`. `aij down`
  removes the workspace's pods (`podman kube down`) and keeps the network,
  which other workspaces may share. A restart reuses it (`--replace`
  recreates pods, not the network).
- **DNS name = pod `metadata.name`.** The DNS plugin (dnsname/aardvark-dns)
  registers the **pod** name,
  not container names. `pod_db` with `metadata.name: db` is
  reached as `db` from every other pod.
- **Co-location via multi-container pods.** Services that need to share
  `localhost` go in the **same** `pod_$name` (multiple containers in one Pod);
  independent services go in separate pods and reach each other by pod name.
  Both compose; neither is a fallback.
- **`hostNetwork: true` is rejected** by `aij check` (host port conflicts on
  shared EC2, loss of isolation).
- **Rootless DNS probe.** Rootless containers lack `CAP_NET_RAW`, so `ping`
  does not work cross-pod. Use `getent hosts <pod-name>` or a TCP connect to
  verify reachability.

### Symlink strategy

The rendered `.opencode/` directory uses **relative symlinks** to source files,
not copies. Edits to source files are immediately live in the running container
(the container mounts `$PROJ_HOME` and `$AIJ_HOME` at their host paths, so symlinks resolve inside
the mount).

Symlink targets are computed at render time via `os.path.relpath` from the
rendered location to the source file, so they are correct by construction
regardless of tree depth — no hardcoded prefix, no re-render mandate on
layout change. `aij check` verifies every symlink resolves (see §Symlink
integrity).

```
$PROJ_HOME/                              ← mounted at the same path in the container
├── components/
│   ├── agent_coder/
│   │   └── agent.md                    ← real source file
│   ├── skill_llvm-build/
│   │   └── SKILL.md                    ← real source file
│   └── pod_opencode/
│       └── pod.yaml
├── .aij/rendered/
│   ├── opencode.json                   ← rendered (real file, merged)
│   ├── kube.yaml                       ← rendered (real file)
│   └── .opencode/
│       ├── agents/
│       │   └── coder.md → ../../../../components/agent_coder/agent.md
│       └── skills/
│           └── llvm-build → ../../../../components/skill_llvm-build
```

The opencode pod must **not** overlay-mount `.opencode/` to a different path —
that would break relative symlinks. Instead, mount `$PROJ_HOME` and `$AIJ_HOME` at their host paths and point
opencode at the rendered files via environment variables:

```yaml
# In components/pod_opencode/pod.yaml
spec:
  containers:
    - name: opencode
      image: ghcr.io/opencode-ai/opencode:latest
      env:
        - name: OPENCODE_CONFIG
          value: ${PROJ_HOME}/.aij/rendered/opencode.json
      volumeMounts:
        - name: home
          mountPath: ${PROJ_HOME}
  volumes:
    - name: home
      hostPath:
        path: $PROJ_HOME
```

### Update propagation

| Action                                                            | Hot?    | How                                                                   |
| ----------------------------------------------------------------- | ------- | --------------------------------------------------------------------- |
| Edit existing agent / skill / tool / plugin / command source file | **Yes** | Symlink resolves to the edited file; no restart                       |
| Edit `opencode-config_$name/opencode.json`                               | **No**  | `aij up` (re-renders `opencode.json`, restarts the pods) |
| Edit a `pod_$name/pod.yaml` or other k8s manifest                  | **No**  | `aij up` (re-renders `kube.yaml`, restarts the pods) |
| Edit an `mcp_$name/mcp.json` server fragment                      | **No**  | `aij up` (re-renders `opencode.json`, restarts the pods) |
| Edit an `image_$name/Containerfile`                               | **No**  | `aij up` (rebuilds the image, restarts the pods) |
| Add or remove a component from a profile                          | **No**  | `aij up` (re-renders `kube.yaml`, symlinks, `opencode.json`; restarts the pods) |
| Add a new component to the catalog                                 | **No**  | Nothing until a profile selects it                               |

"Hot" means the change is visible in the running pod immediately, with no
restart. All non-hot changes go through `aij up` (or `aij sync`, the same
command), which re-renders, says what changed, and restarts all of the
profile's pods, asking first only when opencode has running sessions or
attached terminals. Pods are recreated (stop + start), not live-updated. Use
`aij up --force` to restart them when nothing changed. See
[ADR-009](adr/ADR-009.md); restarting only the affected pods is
[ADR-007](adr/ADR-007.md), deferred.

### Symlink integrity

`aij check` verifies that every symlink in `.aij/rendered/.opencode/` points
to an existing source file. `aij sync` cleans up stale symlinks (orphaned when a
component is removed from a profile) and creates new ones (when a component is
added).

## Validation

`aij check` checks the catalog and renders the selected workspace configuration in a temporary directory.

| Check                | Description                                                                                                                  |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| Parse                | All component files parse in their native format                                                                              |
| Schema               | aij-custom kinds (`profile`, `repo`, `image`) validate against the pydantic models                                              |
| Reference resolution | Explicit profile and repository dependencies must exist. Native references add edges when they match catalog entries. |
| No cycles            | The full dependency graph (profiles + k8s manifest references) is acyclic                                                          |
| Opencode base        | A profile that includes a pod running opencode selects exactly one `opencode-config_$name`                                           |
| MCP config           | Every `mcp_$name` supplies an `mcp.json` object                                                                                          |
| Pod images           | Container `image:` fields referencing an `image_$name` component are in the transitive closure when the catalog supplies that image          |
| Native k8s kinds     | Native manifests use only kinds `podman kube play` supports (Pod, Deployment, PVC, ConfigMap, Secret, DaemonSet, Job); `Service`/`NetworkPolicy` rejected |
| Host networking      | No selected pod manifest sets `hostNetwork: true`                                                                            |
| File existence       | Every file-based component referenced by a profile exists on disk                                                            |
| Symlink integrity    | Existing rendered symlinks point to valid targets                                                                             |

## See also

- [ADR-004: Component catalog, rendering, and Podman runtime](adr/ADR-004.md)
  (the catalog, rendering pipeline, and MCP composition)
- [ADR-006: Cross-pod networking](adr/ADR-006.md) (shared `aij` network,
  pod-name DNS via dnsname/aardvark-dns)
- [ADR-007: Selective redeploy](adr/ADR-007.md) (diff-based reconciliation;
  deferred)
- [ADR-009: Restart the whole profile on change](adr/ADR-009.md) (what
  `aij up`, `aij sync` and `aij down` do today)
- [Architecture overview](ARCHITECTURE.md)
- [README](../README.md)
