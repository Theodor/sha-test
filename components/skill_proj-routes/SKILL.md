---
name: proj-routes
description: How strict a task's flow is — the quick, standard and strict routes, how @taskmaster picks one per task and records it, the path floors that cannot be lowered, and the stop rules that end a loop that is not converging. Load at intake, before dispatching anything for a task that changes code.
---

# Routes: how strict a task's flow is

Strictness depends on the task, not on the repository. At intake (for a bug,
after the investigation) @taskmaster picks one of three routes, records it
with its reason, and the user confirms it at the first approval. Everything
else in `proj-workflow` applies on every route unless this skill says
otherwise.

## The routes

| | quick | standard | strict |
|---|---|---|---|
| For | a small, local, reversible change whose fix is already clear (from the request or the investigation) | anything else that changes code; the default | changes where a mistake is expensive: listed strict paths, data formats, or the user asks |
| Plan | mini-brief in `plan.md` by @taskmaster: problem, exact change, acceptance, tests | `architecture.md` by @architect | `architecture.md`, plus a "Worst case and way back" section: what breaks if the change is wrong, and how to revert it |
| Design review | none | @censor, pre-code | @censor, pre-code, also checking the worst case and way back |
| User approval before code | `Mini-brief status: USER-APPROVED` | `Design status: USER-APPROVED` | `Design status: USER-APPROVED` |
| Code review | @reviewer and @censor (the brief is the design @censor checks against) | @reviewer and @censor | @reviewer and @censor |
| Tests | @tester | @tester | @tester per subtask, then one final run on the final tip of every touched repo after the last fix |
| Before the final report | — | — | the user's go: `Release status: USER-APPROVED` |

A quick change also needs ALL of:

- the change touches no path under `standard_paths` or `strict_paths`;
- it is expected to change at most `quick_max_lines` lines of code (tests
  not counted);
- it has no design freedom: one obvious way to do it, no new interface, data
  structure or algorithm;
- it is reversible by reverting its commits.

If any is uncertain, the route is standard.

## Settings

Read them with `proj_env(kind="process")` (strings; lists of path globs
relative to `PROJ_HOME`):

| Setting | Meaning | When absent |
|---|---|---|
| `default_route` | the route when nothing points elsewhere | `standard` |
| `quick_max_lines` | size limit of a quick change | `40` |
| `design_review_rounds` | @censor design FAILs before you stop the loop (see Stop rules) | `2` |
| `standard_paths` | changes touching these need at least standard | none |
| `strict_paths` | changes touching these need strict | none |

The path lists are a floor: no route below it, whoever asks. Only the user
can choose a route above the floor or a stricter one than you proposed.

## Picking and recording the route

1. Decide from the request and, for a bug, from `investigation.md` (blast
   radius, touched files, the recommended fix). You never read code to
   decide; if the investigation does not say which files the fix touches,
   ask @investigator, or take standard.
2. Write the route line in `plan.md` (under the intake brief) and in
   `worklog.md`:
   `Route: quick — <reason in one line> (floor: none | standard: <path> | strict: <path>)`
3. Present it to the user with the plan you ask them to approve (the
   mini-brief or the design): the route, why, and what it skips. The user's
   approval of the plan confirms the route; a correction from the user
   replaces it. Record the user's words.
4. Going up is always allowed: when the work turns out bigger, riskier or
   less clear than the route assumed (for example @developer reports a
   design decision, or the diff grows past `quick_max_lines`), stop, record
   `Route: <new> — <reason>` and continue on the new route from its first
   step not yet done. Going down needs the user's word.

For a bug report, dispatch @investigator first as before, and ask for a
compact `investigation.md` when the problem looks local: reproduction, root
cause, the fix it recommends, and the files and lines that fix touches. The
route decision depends on that last part.

## Stop rules (every route)

A loop that does not converge costs more than asking. Stop and bring the
decision to the user, with the open issues and your recommendation:

- **Design review** — after `design_review_rounds` @censor FAILs on the
  same design. Show which issues are open, which the architect disputes,
  and what you recommend (accept with the issues listed, revise once more,
  narrow the scope). The user decides; record the decision.
- **Same failure twice** — a review finding, a test failure or a build
  error that comes back unchanged after a fix attempt. A third attempt
  under the same conditions needs new evidence or the user's word.
- **Returning work** — a third rejection at the same gate means the plan is
  wrong, not the code: go back to the plan (the mini-brief or
  `architecture.md`), on a route at least as strict as before.

Record each stop in `worklog.md`: `STOP: <rule> — <what is open>`.
