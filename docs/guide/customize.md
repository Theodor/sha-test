# Customizing your setup

The team's configuration comes from aij's components. You never copy it: you
keep only **your changes**, in two optional files in your workspace
(`$PROJ_HOME`, e.g. `~/work`). `aij up` merges them over the team's files every
time, so updates to the team's configuration reach you, and your changes stay.

| File | Overrides | Format |
|---|---|---|
| `opencode.local.json` | OpenCode's `opencode.json` | OpenCode 2.x JSON, same keys |
| `proj_env.local.yaml` | `proj_env.yaml`: the team's template plus the profile's repositories (from its `repo_*` components) | YAML, same keys |
| `access.local.yaml` | what the agents can see and write | YAML, path: mode ([access.md](access.md)) |

Each file uses the format of the file it overrides, so snippets from OpenCode's
documentation or from the team's files can be pasted as they are.

## How the merge works

- Objects merge key by key: write only the keys you change.
- Any other value (string, number, list) replaces the team's.
- `null` removes the key.
- A key ending in `+` adds its list after the team's list, e.g.
  `"permissions+"`.

Removing single entries from a team list is not supported yet.

## opencode.local.json

Start the file with `$schema`: editors such as VS Code then check it and offer
completion.

Use GLM 5.3 instead of the team's default model:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "model": "gpt-internal/glm-5.3",
  "providers": {
    "gpt-internal": {
      "models": { "glm-5.3": { "name": "GLM 5.3" } }
    }
  }
}
```

Changing `model` moves every agent that uses the team's default model to the
new one, keeping each agent's temperature (its `#t…` variant); the new model
gets the team model's variants unless you define its own. To put one agent on
a different model, set it explicitly:

```json
{ "agents": { "investigator": { "model": "gpt-internal/multimodal-sota#t075" } } }
```

Allow one more command without asking:

```json
{ "permissions+": [ { "action": "bash", "resource": "perf *", "effect": "allow" } ] }
```

Jira posting (none, after your OK, or without asking) and who reads
tickets: [jira.md](jira.md).

Hide an agent you do not use:

```json
{ "agents": { "perf-analyst": { "disabled": true } } }
```

## proj_env.local.yaml

Tools from NFS instead of the image's (the agents get read access to them):

```yaml
tools:
  boot_jdk: /nfs/tools/jdk-27
  jtreg: /nfs/tools/jtreg-8.3
```

More parallel build jobs, and LLVM kept outside the workspace:

```yaml
defaults:
  build_concurrency: 16
repos:
  llvm:
    home: /data/src/llvm
```

## See what is in effect

```sh
aij config              # which local files you have, and the effective files
aij config opencode     # the effective opencode.json
aij config proj-env     # the effective proj_env.yaml
```

A change to either local file restarts the pods on the next `aij up`; the
reason line names the file.

## Coming from compiler-agents

compiler-agents' `setup.sh` copied `opencode.json` and `proj_env.yaml` into
your workspace. aij uses neither. On the first `aij up`, it compares them with
the compiler-agents templates and finds what you changed:

- `proj_env.yaml`: the changes are offered as your `proj_env.local.yaml`
  (same format), after asking.
- `opencode.json`: the changes are shown, for you to carry over into
  `opencode.local.json` by hand: compiler-agents used OpenCode 1.x, whose
  format differs (e.g. `provider` → `providers`, `permission` → a
  `permissions` list).

The old files stay where they are, unused; delete them when you no longer
need them.
