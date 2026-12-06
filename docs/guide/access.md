# What the agents can see and write

The agents run in a container (the opencode pod). They see a host path only if
aij mounts it there, at the same path as on the host. Everything else — NFS,
your home, the rest of the host — does not exist for them.

## The rules

Each rule is a path and a mode:

| Mode | In the pod |
|---|---|
| `write` | visible and writable |
| `read` | visible, read-only (writes fail with `Read-only file system`) |
| `hide` | an empty directory in its place |

The deepest rule containing a path decides, so a writable workspace can hold a
read-only directory and the other way round.

By default:

| Path | Mode | Why |
|---|---|---|
| `$PROJ_HOME` (the workspace) | write | the team's `access.yaml` |
| each repo `home` in `proj_env.yaml`, and its git worktrees | write | so repos kept outside the workspace work too |
| each `tools:` path in `proj_env.yaml` that exists on the host | read | e.g. a boot JDK or jtreg on NFS |
| `$AIJ_HOME` | read | aij's MCP servers and plugins |
| `$PROJ_HOME/.aij` | hide | aij's state: secrets, session data |
| `$PROJ_HOME/.aij/rendered` | read | the agents' configuration |
| `$PROJ_HOME/.aij/rendered/.opencode` | write | OpenCode writes its service state there; re-rendered at every start |

aij's own three rules always apply.

## See and change them

```sh
aij access                       # every rule, its mode and where it comes from
aij access /nfs/tools/jtreg      # what the agents can do there
aij access /nfs/tools read       # let them read it
aij access ~/work/llvm read      # keep them from changing a repo
aij access ~/work/notes hide     # keep them from seeing a directory
aij access /nfs/tools reset      # drop your rule again
```

The command writes `$PROJ_HOME/access.local.yaml`, which you can also edit by
hand; it is merged over the team's rules like the other local files (see
[customize.md](customize.md)):

```yaml
/nfs/tools: read
~/work/llvm: read
${PROJ_HOME}/notes: hide
/nfs/team/shared: null     # drop a team rule
```

Paths are absolute, or start with `~`, `${HOME}` or `${PROJ_HOME}`.

## Is the running opencode up to date?

The pod gets its mounts when it starts, so a changed rule needs a restart.
aij compares the rules with the mounts the running opencode container
actually has (as Podman reports them), not with a record of what it started:

- `aij access` ends by saying whether the running opencode has these rules,
  and if not, lists the differences:

  ```
  The running opencode does not have these rules yet:
    + read /nfs/tools            (allowed, not mounted yet)
    - write /nfs/old             (mounted, no longer allowed)
    ~ /home/me/work/llvm: write -> read
  Apply them: aij up (restarts opencode; runs in progress are interrupted).
  ```

- `aij up` restarts opencode when they differ, even if nothing else changed,
  and prints the same lines with the reason. When they match and nothing else
  changed, it leaves opencode running.
- `aij opencode` warns when they differ and asks whether to restart before
  opening the TUI (without a terminal it only warns).

Restarting interrupts runs in progress; saved sessions stay. So when a
restart is due and opencode is in use (a session is running, or a TUI is
attached), `aij up` lists what would be interrupted and asks first (default:
no). Without a terminal it fails instead. `aij up --force` restarts without
asking.

A rule for a path that does not exist is not mounted (`aij access` marks it),
except that a missing `write` directory inside the workspace named in a rules
file is created.

## What the agents are told

`aij up` writes `$PROJ_HOME/.aij/rendered/access.md`, the list of writable and
read-only paths, and adds it to OpenCode's `instructions`. It tells the agents
that a `Read-only file system` error is deliberate: they should not work around
it but tell you which path they need and why, so you can allow it with
`aij access`.

## Limits

- The rules decide what the container sees. Within that, your own host
  permissions still apply: the pod runs as you, so it cannot write what you
  cannot write.
- Scratch space inside the container (`/tmp`, `/root`) is writable and is
  discarded when the pods restart.
- Network access is not restricted by these rules.
