---
name: proj-routes
description: How strict a task's flow is — the research, hotfix, quick, standard and strict routes, how @taskmaster picks one per task and records it, the path floors that cannot be lowered, and the stop rules that end a loop that is not converging. Load at intake, before dispatching anything for a task that changes code.
---

# Routes: how strict a task's flow is

Strictness depends on the task, not on the repository. At intake (for a bug,
after the investigation) @taskmaster picks a route, records it with its
reason, and the user confirms it at the first approval. Everything else in
`proj-workflow` applies on every route unless this skill says otherwise.

Take the first that fits:

1. **research** — the question is open and the product does not change:
   a bug's cause, a performance gap, "where does X happen". See Research
   route below.
2. **hotfix** — something is failing now for others (the nightly or CI is
   red for everyone, users hit a crash in a shipped build) and the full
   flow would keep it failing. See Hotfix route below.
3. **strict**, **standard** or **quick** — the code routes in the table.

A task often starts on research and moves to a code route once the result
is in (a bug: investigation, then the fix); that is the next route, not a
raise.

Resolve @role names through `proj_env(kind="workflow_roles")` before dispatch.
Use the team's configured `workflow_skills` for performance campaigns.

## The routes

| | quick | standard | strict |
|---|---|---|---|
| For | a small, local, reversible change whose fix is already clear (from the request or the investigation) | anything else that changes code; the default | changes where a mistake is expensive: listed strict paths, data formats, or the user asks |
| Plan | mini-brief in `plan.md` by @taskmaster: problem, exact change, acceptance, tests | `architecture.md` by @architect | `architecture.md`, plus a "Worst case and way back" section: what breaks if the change is wrong, and how to revert it |
| Design review | none | @censor, pre-code | @censor, pre-code, also checking the worst case and way back |
| User approval before code | `Mini-brief status: USER-APPROVED — <who>` | `Design status: USER-APPROVED — <who>` | `Design status: USER-APPROVED — <who>` |
| Code review | @reviewer and @censor (the brief is the design @censor checks against) | @reviewer and @censor | @reviewer and @censor |
| Tests | @tester | @tester | @tester per subtask, then one final run on the final tip of every touched repo after the last fix |
| Before the final report | every criterion has a status; `waiting` is listed as open | same as quick | every criterion has evidence (no `waiting`), then the release decision on the tested candidate |

`<who>` is the authority: the user's words, a standing decision that
covers this gate and route, or an assignment (`proj-workflow` → Records).
On strict, `proj_check_task(step="integration")` identifies the final tested
worktrees and commits before dispatch. The tester records the integrated
result for that revision. `step="release"` checks the evidence before the
taskmaster asks for a release decision. Record the decision with the
returned Release revision. The report requires that approval to follow
the integrated PASS for the current candidate.

A standing decision can approve quick mini-briefs, for example, so the
user is not asked for each one-line fix; the final report still names it.

A quick change also needs ALL of:

- it fixes only what was reported or asked for. Anything more the
  investigation found (a second defect, a hardening, a cleanup) goes into
  the brief as a follow-up for the user to decide, not into the change; if
  the user wants it in this task, the route is standard;
- the change touches no path under `standard_paths` or `strict_paths`,
  no `critical` rule of `PROJ_HOME/invariants.md`, and one repository
  only;
- it is expected to change at most `quick_max_lines` lines, counting every
  changed file except tests: sources, headers, build files, configuration.
  State the files and lines in the route reason;
- it has no design freedom: one obvious way to do it, no new interface, data
  structure or algorithm;
- it is reversible by reverting its commits.

If any is uncertain, the route is standard. Before the reviews, the change
map (`proj_change_map`) measures the actual diff against these limits and
the path floors; the records check stops a subtask whose map puts it above
its route.

## Research route

For understanding without changing the product. No plan approval, no
design or code review, no gate; the rules are about honest results:

- **Before the first run**, the question and what would answer it are in
  `plan.md` (or `perf_log.md`): for a diagnosis, the observations that
  would tell the candidate causes apart; for a measurement, the metric,
  the baseline, the noise, and the gap that would confirm or refute it.
  The perf cycle still needs the user's approval of each campaign plan
  because campaigns cost machine time.
- **Search first**: `proj_findings(query=…)` — start from what is known:
  a finding holds for its setup, so reuse it where this task's conditions
  match and measure again where they differ or the result decides
  something (`references/findings-log.md`); a withdrawn finding is not
  relied on.
- **Experiment code** (debug prints, asserts, probes) stays off the main
  branch and out of any fix commit.
- **The result** is a line in `investigation.md` / `perf_analysis.md`:
  `Result: confirmed | refuted | strong indication | inconclusive — <one
  line>`. Refuted and inconclusive are results too.
- **The findings log**: @taskmaster adds one row per result to
  `PROJ_HOME/findings.md` (`proj-workflow` → `references/findings-log.md`).
- **Next**: a confirmed result that needs a code change becomes a code
  route in the same task (`Route: quick — …` after `Route: research — …`)
  or a new task; its numbers become the acceptance criteria. The records
  check refuses code steps while the route is research.

## Hotfix route

For stopping harm that is happening now. The lasting fix, if the hotfix
is a stopgap, is a separate task on its own route.

- **Prefer the revert**: if a recent commit caused it, reverting it is
  the hotfix.
- **Plan** in `plan.md`, three lines and the criterion:
  `What breaks: …`, `Change: …`, `Way back: …`, and
  `- AC1: <the failure is gone> — check: <the failing build or test>`.
- **One approval** (plan and release in one):
  `Hotfix status: USER-APPROVED — <who>` — the user's go, or a standing
  decision that covers `hotfix`.
- **Code review**: @reviewer and @censor as always (they are fast; the
  review gates are not waivable). **Tests**: @tester runs the failing case
  and the quick suites; the full run may come after the merge.
- **Debt**: everything deferred is a line in `worklog.md`,
  `Debt: <item> — owner: <who>; by: <date or event>`, closed with
  `Debt done: <item> — <evidence>`. Usually owed: the full test run, a
  test reproducing the failure if it was not added, and the post-mortem. The final report lists open debt; the task closes when none is
  open; overdue debt is shown to the user (`proj_process_review`).
- **Post-mortem**: `postmortem.md` in the task folder, owed after a
  hotfix (`proj-workflow` → `references/postmortem.md`): what failed, why
  the tests and reviews let it through, and the protection that now
  catches it.

## Settings

Read settings with `proj_env(kind="process")`. Start each path glob with the
repository key from `proj_env.yaml`, followed by the path from the Git root.
For example, `llvm/lib/Target/**` applies in every checkout of `llvm`.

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
4. Moving from research to a code route is the normal next step, not a
   change of strictness. Going up is always allowed: when the work turns out bigger, riskier or
   less clear than the route assumed (for example @developer reports a
   design decision, or the diff grows past `quick_max_lines`), stop, record
   `Route: <new> — <reason>` and continue on the new route from its first
   step not yet done. Going down needs the user's word.

For a bug report, dispatch @investigator first as before. When the problem
looks local, put this request in the dispatch prompt: "Keep
`investigation.md` compact — reproduction, root cause, the minimal fix for
the reported problem, and the files and lines it touches. List anything else
you find as follow-ups, one line each, without investigating them further."
The route decision depends on the files and lines; the follow-ups go to the
user, not into the quick change.

## Stop rules (every route)

Count a failure or rejection toward these rules only when you can verify
the verdict and its evidence for the design or revision under review.
Count a verified result once, including when you recover it after an
interruption. For a model hiccup, interrupted session, timeout, or missing
result, resume from the last checkpoint. If recovery is exhausted, report
the dispatch blocker and the missing evidence. It does not count toward
a stop or redesign.

When the work itself fails to converge, bring the decision to the user
with the open issues and your recommendation:

- **Design review** — after `design_review_rounds` verified @censor FAILs
  on the same design. Show the open issues and proposed next step.
  The user decides and @taskmaster records the decision.
- **Same failure twice** — a confirmed review finding, test failure or
  build error returns unchanged after a fix attempt. A third attempt
  under the same conditions needs new evidence or the user's word.
- **Returning work** — after the third verified rejection at the same
  gate, return to the mini-brief or design on a route at least as strict
  as before.

Record each stop in `worklog.md` as `STOP: <rule> — <what is open>`.
