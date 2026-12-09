# proj MCP Server

This subproject is the `proj-tools` MCP server: the small, self-contained
Python package that exposes project environment navigation to opencode
agents as the MCP tool `proj_env`, and the task records check
`proj_check_task` (the record lines it reads are listed in the
`proj-workflow` skill, section Records), and the process review signals
across tasks `proj_process_review` (`proj-workflow` →
`references/process-review.md`), and the findings log search
`proj_findings` (`references/findings-log.md`), and the change map
`proj_change_map` (writes `change_map.md` from git; registry format:
`references/rules-registry.md`).

The quick-route budget sums non-test lines and repository keys across the current
implementation subtask maps at review, test, done and report.

The server initializes shared telemetry as `aij-mcp-proj`. Tool spans record
the tool name. Human-readable logs use stderr so stdout carries JSON-RPC.

## Toolchain

- **Python**: managed by **uv** (`.python-version` pins 3.14). Do not invoke
  `python`/`pip`/`pytest` directly — use `uv run <cmd>` so the project venv
  (`.venv/`) is used.
- **Linter**: `ruff` (config in `pyproject.toml` `[tool.ruff]`).
- **Type checker**: `pyright` in strict mode (config in `pyproject.toml`
  `[tool.pyright]`, uses the `.venv` via `venvPath`/`venv`).
- **Tests**: `pytest` with `pytest-asyncio` (unit tests under `tests/`).
  Async tests run automatically via `asyncio_mode = "auto"` (config in
  `pyproject.toml` `[tool.pytest.ini_options]`) — no `@pytest.mark.asyncio`
  decorator needed.

## Setup & Checks

```bash
# One-shot: sync venv, run ruff, pyright, pytest.
./check.sh

# Or step by step:
uv sync                # create/sync .venv
uv run ruff check .    # lint
uv run pyright --warnings  # type check (strict, warnings fatal)
uv run pytest -q       # unit tests (warnings fatal)
```

`check.sh` is the canonical verification script — run it before claiming a
task is done. It exits non-zero if any step fails or emits warnings.

## Layout

```
server.py                 # MCP entry point: imports projtools.tools, runs FastMCP on stdio
pyproject.toml            # project + ruff + pyright config (uv-managed, package=false)
check.sh                  # sync + lint + typecheck + test
projtools/                # the server package
  config.py               # config discovery/loading/caching, path expansion (proj_env.yaml)
  mcp_server.py           # shared FastMCP instance, ToolCtx type alias
  worktrees.py            # git-worktree detection + branch resolution
  records.py              # task records check (route, approvals and who approved,
                          # acceptance criteria and their statuses, verdicts, stops,
                          # files; the receipt, appended to worklog.md)
  changemap.py            # change map from git: size, floors, repos, rules touched
  findings.py             # findings log PROJ_HOME/findings.md: rows, search, add, state
  registers.py            # standing_decisions.md and invariants.md: add with IDs
  process.py              # process review across tasks (friction notes, numbers,
                          # PROJ_HOME/lessons_learned.md, when a review is due)
  tools/
    env.py                # proj_env() — environment navigation
    records.py            # proj_check_task() — records check before a step
    process.py            # proj_process_review() — signals for a process review
    findings.py           # proj_findings(), proj_add_finding(), proj_set_finding_state()
    registers.py          # proj_add_standing_decision(), proj_add_rule()
    changemap.py          # proj_change_map() — write change_map.md for a subtask
tests/                    # pytest unit tests
```

## Before Every Commit

Any change must pass all gates below before committing. No exceptions.

1. **Fix all `check.sh` issues** — run `./check.sh` and ensure it exits 0
   (uv sync → ruff → pyright → pytest). Fix every reported issue; do not
   skip or suppress. If a check is genuinely a false positive, suppress it
   with the narrowest possible noqa/pyright pragma + a comment explaining
   why, not by disabling the rule globally.
2. **Ensure tests cover new functionality** — every new tool, helper, or
   behavior change gets corresponding unit tests in `tests/`.
3. **Update relevant docs** — keep this `AGENTS.md` and the
   the team's `proj_env.yaml.template` (in its `opencode-config_*` component,
   e.g. `opencode-config_jdk`) comments in sync with the code.

## Conventions

- **Internal API**: cross-module helpers (e.g. `config.load_config`) are
  public (no underscore prefix) but excluded from each module's `__all__`,
  so they don't leak via `import *` while remaining accessible to sibling
  modules without pyright false positives.
- **Config is dynamic**: `proj_env.yaml` is loaded as `dict[str, Any]`; the
  schema is user-configurable.
- **No comments** in source unless asked (project convention).

Change maps match route and invariant globs against `<repo key>/<Git path>`.
They resolve both ends of each range to commits. Subtask verdicts carry the
revision from the dispatched map so that an amend requires fresh verdicts.

The status check prints the current plan revision. Task-level design PASS and
design or mini-brief approval records identify that revision. Resolve stops
in the task worklog before continuing. Active legacy tasks need fresh review
and approval records where a revision is now required.

The strict `integration` check returns the current final candidate from
the reviewed change maps and checks each selected worktree. The `release`
check requires a passing integrated test for that candidate and identifies
the test evidence by revision. The report requires a release approval for
that revision after the test.

## Worktree (branch) selector

A repo can be built/tested in a **git worktree** checkout rather than the
maindir. When a tool is given a `branch: str | None = None` keyword arg, the
repo's home path resolves to the worktree checked out on that branch instead
of the maindir.

- Detection: `projtools/worktrees.py` runs a synchronous, low-level
  `git -C <home> worktree list --porcelain` read (the only subprocess not
  routed through a build runner — it is a fast, non-user-facing read).
- No cache: every branch-aware query re-reads `git worktree list`, so a
  long-running server never selects a stale checkout.
- No match (no worktree or maindir on that branch): `config.repo_home` raises
  `ValueError` — a silent maindir fallback would silently use the wrong
  checkout.
- `proj_env(repo="<repo>", kind="worktrees")` returns the detected worktrees
  as JSON (`[{path, head, branch}, ...]`).

## Adding a New MCP Tool

1. Create `projtools/tools/<area>.py` with `@mcp.tool()` functions (import
   `mcp` from `projtools.mcp_server`).
2. Add `from . import <area> as <area>` to `projtools/tools/__init__.py` so the
   decorator runs at import time.
3. Add unit tests under `tests/`.
4. Run `./check.sh`.
