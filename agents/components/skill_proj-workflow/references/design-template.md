Design document template (written by @architect into `architecture.md`):

```md
# <KEY or Short Name> — Design

**Date**: <today>
**Analysis**: the intake brief at the top of `plan.md` in this directory
**Status**: Draft | Design-reviewed (informational, @architect-owned; the
authoritative approval record is "Design status: USER-APPROVED" in
`worklog.md`, written by @taskmaster after the user approves)

## Problem

<1-2 sentences; link to the intake brief>

## Base State

| Repo | Branch | Tip at design time |
|------|--------|--------------------|

- <classify every dependency on existing code: **integral to the task**
  (must exist for the feature to work) vs. **incidental to the current
  base state** (present on this tip only — may disappear on a rebase;
  never a hard prerequisite)>

## Requirements → Design Mapping

| Requirement | Design element | Plan step(s) |
|-------------|----------------|--------------|
| R1 | <component/interface> | 1, 2 |

## Architecture

<The solution design: components, interfaces, data structures, algorithms,
key decisions. Include EXACT code placement (files) and which existing
patterns to follow, with file:line references to the code studied.>

### <Component/aspect subsections as needed>

## Alternatives Considered

| Alternative | Why rejected |
|-------------|--------------|

## Implementation Plan

| Step | Description | Repo / files | Tests | Commit |
|------|-------------|--------------|-------|--------|
| 1 | <small, reviewable step> | | <test per step> | <expected commit> |
| 2 | ... | | | |

<Steps are ordered and map 1:1 to reviewable commits (max 3 per task).
Every requirement is covered by at least one step. This plan is reviewed by
@censor (design review) and then presented to the USER for review and
corrections before implementation starts.>

## Contract between repositories

<only when the change spans repositories (llvm / jcomp / openjdk): what
each side provides and relies on (function, format, flag, ABI), how an old
side meets a new one (works, or refuses clearly), the merge order
(dependencies first, per `proj_env`), and the cross-repository test that
shows both together — as an acceptance criterion>

## Testing Strategy

<what tests prove the design: new tests per step, XFAIL-first for bug
fixes (use the team’s test guidance), scope per the change type>

## Risks

- <design-level risks and mitigations>
```
