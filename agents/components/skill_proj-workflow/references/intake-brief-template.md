Intake brief template (written by @taskmaster from the user's request — no
code reading) at the top of `plan.md`:

```md
# <KEY or Short Name> — Intake Brief

**Issue**: <KEY> - <summary> (if tracked)
**Date**: <today>

## Problem

<1-3 sentences: what needs to be done and why>

## Requirements

- <R1: verifiable requirement>
- <R2: ...>

## Constraints

- <constraints as stated by the user: repos, layering,
  compatibility, performance, deadlines>

> Technical grounding — affected components, base state (branch + tip
> hashes), and the integral/incidental dependency classification — is
> @architect's, recorded in `architecture.md` (see
> `references/design-template.md`). Do NOT fill it here.

## Acceptance Criteria

- AC1: <how we know it is done — concrete and testable> — check: <the test,
  measurement or review that shows it>
- AC2: <...> — check: <...>

## Risks / Open Questions

- <every open question here must be resolved with the user before the
  design starts>

## Out of Scope

- <explicitly excluded, so the design review can check against it>

## Route

Route: <research | hotfix | quick | standard | strict> — <reason in one line> (floor: <none |
standard: path | strict: path>)  (see `proj-routes`; for a bug, filled in
after the investigation)

<quick route only — the mini-brief, the plan the user approves:>
- Exact change: <file(s), what changes, expected lines>
- Acceptance: <which AC of the brief, and the check that shows it>
- Tests: <test added or changed>
- Follow-ups (not in this change; the user decides): <other findings, one line each, or none>
```

After the intake brief, `plan.md` continues with the step-by-step subtask
breakdown (the decomposition @taskmaster derives from the approved design;
on the quick route usually one subtask, the mini-brief).
