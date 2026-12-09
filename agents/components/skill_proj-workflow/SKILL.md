---
name: proj-workflow
description: Shared task workflow for the PROJ agent team — task tracking files under PROJ_HOME/tasks/, agent dispatch, mandatory review cycle, delegation checklist, artifact conventions, worklog rules, reflexive friction-note capture (FRICTION-NOTE) with opt-in lessons-learned propagation, and temporary files policy. Load when starting any subtask, coordinating agents, or writing task artifacts.
---

# PROJ Task Workflow

<!-- For maintainers: why the workflow is like this (routes, records checks,
tools over edit permissions) is in aij's docs/adr/ADR-011.md. -->

## Resolve the team's roles

At intake, call `proj_env(kind="workflow_roles")`. In these skills and the
records check, an @name denotes a workflow duty. Dispatch to the agent ID
that the team maps to that duty. For example, with `architect: designer`,
send the design task to `designer`. A team using matching IDs can omit
the mapping. Keep the duty names in record lines so that the checker can
recognize verdicts from different teams.

Call `proj_env(kind="workflow_skills")` for the team's skill IDs by duty.
Load the listed skills for the step. Where a team supplies no additional
skill, follow the shared procedure and the agent's own instructions.

## Friction Notes (always-on rule)

<!-- FRICTION-NOTE:CANONICAL:BEGIN -->
When you hit instruction friction — a wasted step, a wrong turn from an unclear
instruction, an instruction that was missing or contradictory, or information
you had to re-derive that an instruction should have given you — append a
`[FRICTION-NOTE]` to your worklog BEFORE continuing. Keep it terse; capture
now, analyze later.

[FRICTION-NOTE] <one line: the misbehavior / friction / wasted step you hit>
cause: <which instruction, agent doc, or skill was problematic or missing>
want:  <what the instruction should say or add instead>

Where it goes: your own worklog — `subtask_worklog.md` for subtasks,
`investigation_log.md` for investigations, and the task's `worklog.md` (via
`proj_append_worklog`, one-line entries) when no subtask exists yet
(task-level design runs). NEVER put a FRICTION-NOTE in a numbered issue
file (`review_*.md`, `censor_*.md`, `testing_*.md`), which are for review
findings only. The tag is `[FRICTION-NOTE]` (findable with
`rg -n "FRICTION-NOTE" <task dir>`).
<!-- FRICTION-NOTE:CANONICAL:END -->

### Friction-note reminder (embedded in scaffolding)

<!-- FRICTION-NOTE:ROLE-REMINDER:BEGIN -->
> **Friction notes:** when you hit instruction friction, append a
> `[FRICTION-NOTE]` (tag + `cause:` + `want:`) to your worklog
> (`subtask_worklog.md`, or `investigation_log.md` for investigations) before
> continuing — see the `proj-workflow` skill.
<!-- FRICTION-NOTE:ROLE-REMINDER:END -->

## Task Tracking Files

Discover `PROJ_HOME` via `proj_env(kind="defaults")` — the `proj_home` field gives
the root path. All task tracking files go under `PROJ_HOME/tasks/`.

For each task, @taskmaster creates:
1. `plan.md` — the intake brief (problem, requirements, constraints,
   acceptance criteria, out of scope — template:
   `references/intake-brief-template.md`) followed by the step-by-step
   subtask breakdown
2. `worklog.md` — progress tracking and the dispatch ledger

Each subtask must produce a working, tested solution (possibly of incomplete
functionality). When working on subtask subagents maintain their own worklog
(`subtask_worklog.md`, or `investigation_log.md` as per their instructions).

Only @taskmaster edits `plan.md` and `worklog.md`; the only exception is
one-line verdict and `[FRICTION-NOTE]` appends via the
`proj_append_worklog` tool (append-only, no read) as defined in the
design-review and worklog rules.

After subtask completion, @taskmaster MUST update `worklog.md` with a concise
summary of key findings from subtask worklog before proceeding to the next subtask.
An empty or stale `worklog.md` is a process violation.

After finishing all the subtasks full functionality must be complete.

Worklog files are append-only: never erase existing content — only append.

**Appending to a worklog:** `echo >>` / `sed -i` shell appends are blocked by
the reviewer/censor-style bash allowlists (they are NOT blocked for bash `*`
agents such as @tester/@developer). To append to a shared worklog
(`subtask_worklog.md`, `worklog.md`, `investigation_log.md`) WITHOUT reading
it, use the `proj_append_worklog` tool — append-only: it never overwrites or
truncates the file and never returns its content. @reviewer and @censor MUST
use it for every entry they add to a shared worklog — one-line verdicts and
FRICTION-NOTEs alike (review isolation forbids them from reading those
files, so read-then-edit is not an option for them), and they append only a
one-line verdict, keeping concrete findings in their own numbered file.
Non-review agents (developer, tester, architect, investigator) may keep
using the `edit` tool — read the file, then append your entry (do not
rewrite existing content) — or use `proj_append_worklog` as well.

## Checkpointing (Mandatory for Long or Deep Tasks)

Agents are often interrupted mid-task (session stop, model hiccup, timeout).
To make work resumable, EVERY agent that performs a long task or real deep-dive
exploration MUST write incremental checkpoints to its worklog AS IT WORKS -
not only the final result.

**Exception for @reviewer/@censor (review isolation):** checkpointing is still
mandatory for a reviewer/censor deep-dive, but review isolation overrides the
"key findings → shared worklog" mandate below. A reviewer/censor writes its
findings/checkpoints to its OWN numbered file (`review_*.md` / `censor_*.md`)
and appends only a verdict-level note to `subtask_worklog.md` via the
`proj_append_worklog` tool — the append-only worklog tool, which adds the
entry without reading the file (e.g. `Reviewer verdict: PASS — revision <id>` or
`Censor verdict: PASS — revision <id>`). Do NOT write concrete review
findings, per-issue details, or margin notes into `subtask_worklog.md` — not
even in a mid-review checkpoint. For a reviewer/censor, the numbered file plus
the one-line verdict is the resumable checkpoint; other agents keep writing
concrete key findings to the shared worklog as described below.

When to checkpoint (write a note to subtask worklog):
- Before starting a long run (test suite, build, review of a large diff,
  investigation) — record your plan and starting state.
- Whenever you have a partial result, a strong hypothesis, or a decision
  that a future session would need to know.
- Before any point where you might be interrupted — if in doubt, checkpoint.

What each checkpoint must contain (so the next session can resume):
- What you did / what is still pending.
- Key findings, results, or partial outputs (be concrete, e.g. exact failing
  test names, paths, counts). Exception: for @reviewer/@censor, findings go to
  their own numbered file (`review_*.md` / `censor_*.md`), not the shared
  worklog — see the reviewer/censor isolation exception above.
- Current repo state relevant to the task (branch, commit, files changed,
  commands already run).
- The next step.

Rules:
- A checkpoint is a short, factual status note. Write it as soon as you have
  something worth preserving. Do not wait until the task is complete.
- On resume, the FIRST thing you do is read the existing worklog checkpoints
  and continue from the last one — never restart from scratch.
- Append-only: never erase a previous checkpoint.

## Agent Dispatch (@taskmaster)

@taskmaster never does technical work — every piece of work is delegated to a
specific agent:

| Work type | Agent | Notes |
|-----------|-------|-------|
| Plan the architecture of a fix | @architect | The ONLY agent that writes architecture plans; never writes code |
| Write or fix code/tests | @developer | The ONLY agent that writes code; follows @architect's plan when one applies |
| Investigate a bug root cause | @investigator | The ONLY agent that investigates bugs |
| Code review (correctness, conventions) | @reviewer | Never edits code |
| Architecture review (design, minimalism) | @censor | Never edits code |
| Run tests, verify they pass | @tester | Never edits code or tests |

NEVER schedule "general tasks" or do work yourself.

**Nested orchestration subagent dispatch is unavailable.** Agents must NOT
dispatch a nested orchestration/`taskmaster` subagent — the environment's
`subagent_depth` limit rejects it with "Subagent depth limit reached (1)".
Return summaries directly to @taskmaster instead. Leaf research subagents that
an agent is explicitly granted (e.g. @architect's `explore`) are unaffected.

## Review Cycle (MANDATORY for every subtask that needs implementation)

Which gates a task passes depends on its route (`proj-routes`): the quick
route replaces the design-first gates with a USER-approved mini-brief; the
standard and strict routes pass them as below; the strict route adds a final
run and the user's release go. The stop rules of `proj-routes` end any loop
here that does not converge.

**Once per task** on the standard and strict routes (before the first
implementation subtask) @taskmaster delegates to @architect, who writes a task-level `architecture.md` in the task
directory (`PROJ_HOME/tasks/<task>/`). Per-subtask @architect runs happen only
for subtasks marked "architect-planned" in `subtask.md`.

### Design-First Gates (once per task, before the first implementation subtask)

1. **Design review** — after @architect writes the task-level
   `architecture.md`, @taskmaster dispatches @censor to review the DESIGN
   pre-code: requirements coverage, correctness, minimality,
   conventions/layering, plan quality, test strategy (use the team’s design review checklist). The verdict line goes to
   the task's `worklog.md` via the `proj_append_worklog` tool (append-only,
   no read) — including a PASS with no issues; the censor also states the
   verdict in its final message. @architect reports task-level design
   progress in its final message; @taskmaster records the dispatch in the
   ledger. Issues → @architect revises → re-review. NEVER present an
   unreviewed design to the user.
2. **USER plan approval** — @taskmaster presents `architecture.md` to the
   user: the architecture and the implementation plan, compact and
   readable; optional scope is presented deferred-by-default with a
   recommendation, so the user rules on scope without discovering it
   mid-review. The user reviews and corrects; corrections → @architect
   revises (substantive/MEDIUM+ changes go back through the @censor design
   review) → the user confirms. Implementation NEVER starts without
   explicit user approval of the plan. Record the approval in
   `worklog.md` immediately: `Design status: USER-APPROVED` — the worklog
   is the source of truth for this gate; the Status line inside
   `architecture.md` is informational and @architect-owned (NEVER dispatch
   @architect just to update it).
3. **Quick route (mini-brief)** — a task on the quick route (`proj-routes`),
   or a trivial, fully-scoped subtask with no design freedom inside a larger
   task, skips the @architect/@censor design gates: @taskmaster writes a
   mini-brief (problem, exact change, acceptance, tests) in `plan.md` (for
   a subtask: its `subtask.md`), gets the USER's approval, records
   `Mini-brief status: USER-APPROVED` in `worklog.md` (for a subtask:
   `subtask_worklog.md`), then dispatches @developer with the brief as its
   design contract. The review and testing gates STILL apply: the
   mini-brief commit range is reviewed by BOTH @reviewer and @censor and
   tested by @tester exactly as in the full flow — a
   `Mini-brief status: USER-APPROVED` record approves the plan substitute,
   never a review waiver.

### Per-Subtask Cycle

For each implementation subtask, follow this exact sequence:

> Review-only or investigation subtasks skip the @architect plan step (the
> once-per-task preamble above) and go straight to @developer work / review as
> applicable.

1. **@developer** implements the subtask per the applicable section of the
   task-level `architecture.md` (or the subtask-level `architecture.md`, if
   @taskmaster marked the subtask "architect-planned") and commits
2. **@reviewer** AND **@censor** review (call them in parallel). The review
   subject is the COMMIT RANGE @developer reported — never the working
   tree. @censor also checks design conformance: plan coverage, no
   unplanned functionality, documented deviations (use the team’s design conformance checklist)
3. If issues found → **@developer** fixes and amends commit → re-review
4. Only after BOTH pass with NO issues → **@tester** verifies
5. Only after @tester passes → subtask is complete

**Design boundary:** @architect designs the solution *forward* (what to build
and how, in `architecture.md`); @taskmaster decomposes and coordinates the task
(*plan.md*, subtask scaffolding); @censor reviews the design *forward*
(pre-code review of `architecture.md`) and the *implemented* design *backward*
(design, minimalism, layering, conformance with the approved plan). These are
distinct roles, not interchangeable.

**CRITICAL**: Never move to the next subtask until:
- @reviewer, @censor, and @tester have all passed with no issues
- All MEDIUM+ comments from @reviewer and @censor are addressed
- All unaddressed LOW comments from @reviewer and @censor are documented and
  included in the report for further action
- All changes are committed

## Records (what the records check reads)

@taskmaster runs `proj_check_task` (proj MCP server) before each step
(`approval`, `code`, `review`, `test`, `done`, `report`; `status` to see
where a task stands) and does not take a step it answers BLOCKED for. The
check reads only these record lines; everything else in the worklogs is free
text. Write each one at the start of a line (a list bullet and a time stamp
before it are fine), plain, NOT inside backticks or quotes — a quoted
mention ("next: record `Design status: USER-APPROVED`") is not a record.

| Record line | Written by | Where |
|---|---|---|
| `Route: <research\|hotfix\|quick\|standard\|strict> — <reason> (floor: …)` | @taskmaster | `worklog.md` and `plan.md`; the latest in `worklog.md` counts |
| `Result: <confirmed\|refuted\|strong indication\|inconclusive> — <one line>` | @investigator, @perf-analyst | `investigation.md`, `perf_analysis.md` |
| a row `\| F-NNNN \| … \| <task>/<file> \|` | @taskmaster with `proj_add_finding`, one per research result; state changes with `proj_set_finding_state` | `PROJ_HOME/findings.md` (`references/findings-log.md`) |
| `What breaks: …`, `Change: …`, `Way back: …` (hotfix) | @taskmaster | `plan.md` |
| `Hotfix status: USER-APPROVED — <who>` | @taskmaster, after the user's go | `worklog.md` |
| `Debt: <item> — owner: <who>; by: <date or event>` / `Debt done: <item> — <evidence>` (hotfix) | @taskmaster | `worklog.md` |
| `Censor verdict: PASS — revision <id>` / `FAIL … — revision <id>` (design review) | @censor | task `worklog.md` |
| `- AC<n>: <criterion> — check: <test, measurement or review>` | @taskmaster (intake brief, Acceptance Criteria) | `plan.md`; part of the plan the user approves |
| `Design status: USER-APPROVED — <who> — revision <id>` / `Mini-brief status: USER-APPROVED — <who> — revision <id>` | @taskmaster, after the decision on that revision | task `worklog.md` |
| `Assignment: <who decides what> — user: "<words>"` | @taskmaster, from the user's words | `worklog.md`, before the approval that cites it |
| `Reviewer verdict: <result> — revision <id>`, likewise for Censor (code review) | @reviewer, @censor | the subtask's `subtask_worklog.md` |
| `Tester verdict: <result> — revision <id>` | @tester | the subtask's `subtask_worklog.md` |
| `Criterion AC<n>: passed — <evidence>` (or `failed`, `waiting`, `not applicable` — `<reason>`) | @tester for what the tests show; @taskmaster for what review or inspection shows, and for the user's waivers | `subtask_worklog.md` / `worklog.md` |
| `Release status: USER-APPROVED — <who>` (strict route) | @taskmaster, after the user's go | `worklog.md` |
| `STOP: <rule> — <what is open>` / `STOP resolved: <worklog line number> — <decision or evidence>` | @taskmaster | task `worklog.md` |
| `change_map.md` (`Revision:` for the resolved commit ranges, `Floor:`, `Quick route:`, `Crosses repositories:`, `Rules touched:`) | generated by `proj_change_map`, never by hand | the subtask folder, before the reviews and after each amend |
| `Rule INV-<n>: kept — <evidence>` / `changed — user: "<words>"` / `broken — …` | @tester (the rule's check run), @taskmaster (from the censor's review) | `subtask_worklog.md` / `worklog.md` |
| `Upstream: <project> — <how it is submitted>` | @taskmaster, from the user's words | `plan.md`, with its section `## Provenance` (`references/provenance.md`) |
| `Ticket: <KEY>` | @taskmaster, when the request names a Jira ticket | `plan.md`, near the top |
| `Jira comment: <KEY> — <approval\|receipt> — posted` (or `— not posted: <why>`) | @taskmaster, after each Jira post or refused post; two points at most (`docs/guide/jira.md` in aij) | `worklog.md` (`proj_append_worklog`) |
| `- SD-<n> — gates: …; words: "<the user's words>"; …` | @taskmaster with `proj_add_standing_decision`, from the user's words | `PROJ_HOME/standing_decisions.md` |
| `## INV-<n>: <rule>` and its fields | @taskmaster with `proj_add_rule`, on the user's decision | `PROJ_HOME/invariants.md` (`references/rules-registry.md`) |
| `Receipt: <date> — proj_check_task(step="report")` and the receipt quoted below it | appended by `proj_check_task(step="report")` when it passes, never by hand | `worklog.md` |

An approval counts only after the latest `Route:` line: raising the route
needs the approval of the new route's plan. The latest verdict of each agent
counts. Record keys may be bold (`**Route:** quick`). Files the check also
expects: `plan.md`; `architecture.md` (standard, strict; strict with a worst
case and way back); `subtask.md` and `subtask_worklog.md` per subtask;
`review_*.md`, `censor_*.md`, `testing_*.md` next to the verdicts; on the
research route `investigation.md` or `perf_analysis.md` with its `Result:`
line and the task's row in `PROJ_HOME/findings.md`; after a hotfix,
`postmortem.md`; `change_map.md` per implementation subtask from the review
step on; a section `Contract between repositories` in `architecture.md`
when a change map crosses repositories; a status for every rule a change
map touches (registry: `references/rules-registry.md`); a section
`## Provenance` in `plan.md` when it names an upstream.

`findings.md`, `standing_decisions.md` and `invariants.md` in PROJ_HOME,
`change_map.md`, and the `Receipt:` block are written by the proj tools
named above, never with edit or a shell command: the tools pick the IDs and
the format the checks read. Worklog appends by other agents go through
`proj_append_worklog`.

**Who approved.** Every approval line ends with its authority, one of:

- `— user: "<the user's words, verbatim>"` — the user's answer;
- `— standing decision SD-<n>` — a decision the user made once for a kind
  of work, kept in `PROJ_HOME/standing_decisions.md`, one line each:
  `- SD-1 — gates: mini-brief; routes: quick; words: "<the user's words>";
  conditions: <when it holds>; since: <date>; revisit: <date>`. It counts
  only for the gates (`mini-brief`, `design`, `release`, `hotfix`) and routes it
  names (no `routes:` — every route). @taskmaster records one with
  `proj_add_standing_decision` only from the user's explicit words, and
  tells the user when it used one;
- `— assignment` — the user named someone else to decide for this task;
  an `Assignment:` line with the user's words comes first.

**Acceptance criteria.** Each criterion in `plan.md` has an ID (`AC1`, …)
and the check that will show it. Before the final report each has a status
(the latest counts: the subtasks in order, then `worklog.md`): `passed`
with its evidence; `failed`; `waiting` with what is still to run (strict
route: blocks the release); or `not applicable` with a reason. Approving
the work does not waive a criterion; only the user's words do:
`Criterion AC2: not applicable — waived by the user: "<words>"`.

**Receipt.** When the `report` step passes, the check prints a receipt —
route, who approved and on what authority, each criterion's status and
evidence, the follow-ups the user decides, and the gaps (warnings, stops) —
and appends it to the task's `worklog.md` under a `Receipt: <date>` line
(quoted with `> `, so its lines are not records; the same receipt is not
appended twice). The process review counts a task as closed by that line.
@taskmaster puts the receipt in the final report as it is; gaps are never
trimmed.

## "architect-planned" marker

Whether a subtask gets its own @architect pass is decided by a single marker in
the subtask's `subtask.md`. Define it here; reference the token `"architect-planned"`
verbatim in every location that uses it.

- **Where**: in the subtask's `subtask.md`, as a `>` blockquote line near the
  top (e.g. under `## Objective` or `## Constraints`).
- **Canonical string**: `> **architect-planned**: <reason>` — e.g.
  `> **architect-planned**: new allocation algorithm not covered by the
  task-level plan.`
- **Present**: the subtask requires its own @architect pass. @taskmaster
  invokes @architect before delegating to @developer; @architect writes a
  **subtask-level** `architecture.md` in the subtask directory; @developer must
  hard-stop if that plan is missing.
- **Absent (default)**: the subtask is **not** architect-planned. @taskmaster
  does NOT invoke @architect for it; @developer proceeds from the
  **task-level** `architecture.md`; the hard-stop does not apply.
- **What triggers it**: design-heavy subtasks the task-level plan does not cover
  (new algorithm/design decision, new data structure or API, multi-file
  integration, or a design question the task-level plan does not answer).
- **What does NOT trigger it**: routine / mechanical subtasks fully specified
  by the task-level plan (known pattern applied, mechanical edits, no design
  decisions).

## Delegation Checklist (@taskmaster)

Before delegating ANY subtask, you MUST:

1. **Create the subtask directory** `PROJ_HOME/tasks/<task>/<NNN>_<Name>/`
   (e.g., `001_Implement_Foo/`) containing:
   - `subtask.md` — description for agents; MUST state the absolute path(s) to
     the file(s) being corrected/investigated (not just a name), so agents
     don't have to `ls` to locate them
   - `subtask_worklog.md` — agents write progress here
   Delegating without these files is a process violation.

   Both scaffold files MUST carry the FRICTION-NOTE reminder (the always-on
   capture rule). Use this header template for `subtask_worklog.md`:

   ```markdown
   # <NNN>_<Name> — Subtask Worklog

   > **Friction notes:** when you hit instruction friction, append a
   > `[FRICTION-NOTE]` (tag + `cause:` + `want:`) to your worklog
   > (`subtask_worklog.md`, or `investigation_log.md` for investigations) before
   > continuing — see the `proj-workflow` skill.
   ```
   (Append-only. Agents write progress here.)

   Use this header template for the task's `worklog.md`:

   ```markdown
   # <task> — Task Worklog

   > **Friction notes:** when you hit instruction friction, append a
   > `[FRICTION-NOTE]` (tag + `cause:` + `want:`) to your worklog
   > (`subtask_worklog.md`, or `investigation_log.md` for investigations) before
   > continuing — see the `proj-workflow` skill.
   ```
   (Append-only.)

   Never mark the worklog agent-exclusive; one-line verdict and
   `[FRICTION-NOTE]` appends via `proj_append_worklog` are defined channels
   (see the ownership rule).

   And include a one-line "capture FRICTION-NOTEs" reminder in `subtask.md`
   (e.g. under its `## Constraints` / a `> **Friction notes:** ...` line), so
   every agent is reminded at the point of work.

2. **Ensure a task-level `architecture.md` exists** (invoke @architect once
   per task, before the first implementation subtask, to create it in the task
   directory `PROJ_HOME/tasks/<task>/`; dispatch @architect to create it if
   missing) — then run the
   Design-First Gates above: @censor design review, USER plan approval
   (record `Design status: USER-APPROVED` in `worklog.md`). Reference the
   relevant sections in the @developer prompt. Invoke @architect per subtask
   ONLY when the subtask introduces design questions the task-level plan does
   not cover — mark such subtasks "architect-planned" in `subtask.md`; for
   those, @architect writes a subtask-level `architecture.md` in the subtask
   directory. Delegating an "architect-planned" subtask without its
   `architecture.md` is a process violation — @developer will hard-stop on a
   missing plan.

   > **Refer to code by symbol/content, not line numbers, and cross-check
   > factual claims against ground truth.** Architecture and implementation
   > plans (e.g. `architecture.md`) should reference code by symbol or content,
   > and note that line numbers are approximate — line anchors drift across base
   > commits/worktrees and caused agents to waste steps reconciling them.
   > @architect must cross-check every concrete factual claim it writes (paths,
   > directory structures, version numbers, build layout) against an
   > authoritative/`ls`-verified source (e.g. an investigation report, `ls`
   > output) before @developer copies it — do NOT transcribe unverified facts; a
   > wrong claim in the plan gets copied into the implementation and is only
   > caught in review.

3. **In the @developer prompt, include:**
   - The absolute path to the subtask directory
   - An explicit instruction: "Commit your changes with git before reporting
     completion"
   - The issue/task tag for the commit prefix (e.g. `[<TICKET>]`) — and
     NOTHING else about the commit message. Never pre-write, suggest, or
     "shape" the title or body, not in the prompt and not in the
     `subtask.md` scaffolding: the message is authored solely by @developer
     using the team’s commit skills.

   > **Commit-related dispatch prompts:** load the team’s commit skills before writing any commit-related dispatch prompt
   > (developer or reviewer).

   > **Command style for agent instructions:** the bash tool's permission
   > allowlist blocks chained/`;`-joined/`&&`/piped/redirect commands (e.g.
   > `cd <repo> && git ... | ...`, `2>&1`). When instructing agents, prefer
   > using the tool `workdir` parameter and `git -C <path>`, split commands,
   > and fall back to the `read`/`grep`/`glob` tools for large trees.

   > **Dispatch-prompt channels:** never improvise or countermand an artifact,
   > verdict, or worklog channel in a dispatch prompt — a defined channel that
   > appears unavailable is the subagent's STOP-and-report outcome, never an
   > ad-hoc substitute (channels are defined by this skill and the agent's own
   > instructions).

4. **In the @reviewer, @censor, @tester, and @investigator prompts, include:**
   - The absolute path to the subtask directory
   - An instruction: "Write ALL artifacts in this directory"
   - For @reviewer/@censor prompts, NEVER tell them to read another agent's
     numbered review file (`review_*.md` / `censor_*.md`) or the other
     agent's worklog findings. For a re-review, point them at the commit/ref
     and a short VERDICT SUMMARY carried in the prompt (e.g. "@reviewer prior
     verdict: FAIL (1 MEDIUM); @censor prior verdict: PASS") rather than
     telling them to open the other agent's file. The verdict summary is
     @taskmaster coordination context ONLY — it is not the other agent's full
     finding, and a re-reviewing agent must still judge solely from its own
     read of the commit/diff, not from the carried verdict.

5. **Before calling @reviewer/@censor, verify the commit exists:**
   Run `git log -1` in the repo and confirm a new commit was created since
   delegation. If no commit exists, send @developer back to commit before
   proceeding to review.

## Bug Investigation Delegation (@taskmaster)

Never investigate bugs yourself. Delegate investigation to @investigator,
fixes to @developer, then run the normal review cycle.

For standalone investigations:
1. **Create directory:** `PROJ_HOME/tasks/<KEY>-investigation/`
2. **Create scaffolding file ONLY:**
   - `subtask.md` — brief description of the investigation task for the agent
     (include a "capture FRICTION-NOTEs in `investigation_log.md`" reminder)
3. **Delegate to @investigator** — pass the absolute path to
   the investigation directory. Include the instruction:
   "Write ALL artifacts in this directory."
4. **@investigator writes the deliverables:** `investigation_log.md`
   (during the process) and `investigation.md` (final report).

This is a special case of the Delegation Checklist: the directory pattern
`<KEY>-investigation/` replaces `<task>/<NNN>_<Name>/`, no numbered
subdirectory is needed, and only `subtask.md` is created as scaffolding —
`investigation_log.md` serves as the progress log.

NEVER create or write `investigation.md` or `investigation_log.md` yourself —
those are @investigator's deliverables, not scaffolding files.

## Friction Notes & Lessons Learned

Agents register "instruction friction" reflexively in their worklogs; @taskmaster
distills it later.

### Reflexive capture (all agents, always-on)

The always-on capture rule and its exact `[FRICTION-NOTE]` format are defined
at the top of this file (see "## Friction Notes (always-on rule)"). That is the
single authoritative definition — the trigger, the `tag`/`cause:`/`want:`
format, and the "worklog, not numbered issue files" placement.

### Distill (@taskmaster, after a subtask completes)

After a subtask completes, @taskmaster scans the worklogs
(`subtask_worklog.md`, `investigation_log.md`, and the task's `worklog.md`)
for `[FRICTION-NOTE]` entries and aggregates them into `lessons_learned.md`
in the task directory: dedupe, group by the affected skill / agent doc, and
state the concrete instruction change each implies. Only @taskmaster writes
`lessons_learned.md`; agents never do.

When the user accepts the offer at the final report, @taskmaster adds a
section `## How the cycle went`: the timings (intake, approvals, reviews,
tests), what went well, what went wrong. A failure of the product is not a
lesson here: it gets a post-mortem (`references/postmortem.md`).

### Propagate (opt-in, gated by `defaults.lessons_propagation`)

Converting distilled lessons into actual agent/skill edits is opt-in and OFF by
default. @taskmaster reads `defaults.lessons_propagation` via
`proj_env(kind="defaults")`; absent/false = OFF. When OFF, recording and distilling
still happen, but propagation is NOT scheduled. When ON, @taskmaster schedules a
propagation subtask (turn distilled lessons into skill/agent edits) at the very
end of the overall task, and NEVER does so silently — always consult the user
before engaging on propagation.

### Process review (across tasks)

Lessons per task do not show what repeats. `proj_process_review` (proj MCP
server) reads all task folders: friction notes grouped by the agent or
skill they blame, routes and raises, who approved, criterion statuses and
waivers, FAIL verdicts and stops, and the project's lessons
`PROJ_HOME/lessons_learned.md` (its reviews and change log: the
propagation above, across tasks). @taskmaster runs it with `brief=True`
after each final report and offers a review when it is due;
`/process-review` runs the review: proposals for the user to decide, then
the change log.
Procedure, proposal and log formats: `references/process-review.md`.

### Verify & supersession

- **Verify** — the review cycle covers any skill/agent edits like any other change.
- **Supersession** — knowledge notes are dated. When later evidence contradicts an
  earlier note, mark the stale claims as SUPERSEDED with a pointer to the correction;
  never leave contradictory documentation. At root-cause milestones, re-check open
  knowledge notes for contradiction before carrying them forward. This applies to
  knowledge agents load and act on (skills, active guides); historical task
  artifacts stay as written — do not annotate them retroactively.

## Developer Rules

- Do NOT begin work until @taskmaster has created the subtask directory
  containing `subtask.md`. If it does not exist, STOP immediately and report
  to @taskmaster. Do NOT create the directory yourself.
- You MUST `git add` and `git commit` your changes before reporting completion
  to @taskmaster. Reporting "done" without a commit is a process violation.
- Author the commit message yourself, using the team’s commit skills. If a dispatch
  prompt or `subtask.md` contains suggested message wording, ignore it —
  the skills are the only authority for the message.
- After committing, verify your commit exists with `git log -1`.
- Update `subtask_worklog.md` with what was done. Never erase existing content.
- Check `review_*.md` / `censor_*.md` in the subtask directory for review
  findings (the shared `subtask_worklog.md` carries only verdict lines). Fix
  issues and amend the commit. Repeat until no more feedback, then report
  completion to @taskmaster.
- **Verify repo state before a revert/rebuild/stale-oracle run.** Before reversing a fix,
  rebuilding, or running a stale oracle (e.g. an unfixed `opt`), confirm the repo is in the
  expected state: `git status` shows no staged/other-task changes, and `git log -1` matches
  the expected HEAD/branch. If it has diverged, STOP and report to @taskmaster.

> **Reconfigure after a build-affecting change.** Removing CMake targets/options (or any
> build-affecting change) can leave a stale `build.ninja` / `CMakeCache.txt` that still records
> the removed targets and misleads verification (e.g. a target no longer present in the sources
> still appears in a cache that predates the change). Reconfigure or clean the build tree rather
> than trusting the old cache.

- **A blocker claim must be a verified fact.** Try the documented alternatives
  before writing that something is impossible in this environment; report
  failed attempts as attempts, not as impossibilities.
- **Diagnostic instrumentation lifecycle.** Debug prints/tracing added to pin down a
  bug are committed as clearly marked diagnostic commits. Revert them before landing
  the real fix so the fix commit contains only the functional change.
- **Branch hygiene.** Work on a local branch dedicated to the change, named after the
  issue (`<KEY>-<short-desc>`). Do not land a
  fix on a branch carrying unrelated experiment commits — reconcile first (fresh
  branch or cherry-pick) so each commit is self-contained.

  > **Use the repo's real default/mainline branch.** When instructions say to create a
  > branch from "master" / a clean base, reference the repo's actual mainline branch and
  > verify it — `git branch -a` lists every local and remote mainline without assuming a
  > remote name. `git symbolic-ref refs/remotes/<origin>/HEAD` applies only if you know
  > the remote name. A local `master` ref may be stale and not match the intended base
  > (the real mainline may be `Main`/`master`).

  > **A `git worktree` is NOT the default when a checkout has concurrent in-flight work —
  > get user consent first.** If a repo checkout is shared with concurrent in-flight work
  > (another branch / staged / unstaged changes), do NOT automatically fork a worktree.
  > @taskmaster must first ask the user which branch strategy to use: (a) isolate the task in
  > a `git worktree add <path> -b <branch> <mainline>` from the clean mainline, (b) switch the
  > existing checkout to a new branch, or (c) the user handles the branching themselves. Only
  > proceed with a worktree after explicit user consent. Once a worktree is approved: (i)
  > verify `git status`/`git log -1` before starting, and (ii) never touch the shared
  > checkout's dirty tree or its branch.

  > **`git worktree add` of a large checkout can time out.** Creating a worktree of a
  > checkout with hundreds of thousands of files (e.g. a JDK source tree) can exceed the
  > default bash command timeout and abort — the branch is created but the directory is
  > removed. Use a larger timeout / retry if the worktree add fails.

## Artifacts

Write ALL artifacts ONLY in the directory that @taskmaster provided.
Subtask artifacts go in the subtask directory; the once-per-task
`architecture.md` and @taskmaster's `plan.md`/`worklog.md` go in the task
directory (`PROJ_HOME/tasks/<task>/`). If @taskmaster did not provide a
directory, STOP and report that the directory is missing. Do NOT create files
elsewhere. Task tracking artifacts go ONLY in `PROJ_HOME/tasks/...`
directories — NEVER write them to a repo root or any other location.

| Agent | Files |
|-------|-------|
| @taskmaster | `plan.md`, `worklog.md`, `lessons_learned.md` (task and PROJ_HOME), `postmortem.md`, subtask scaffolding (`subtask.md`, `subtask_worklog.md`); through proj tools: `PROJ_HOME/findings.md`, `standing_decisions.md`, `invariants.md` |
| @architect | task-level `architecture.md` in the task directory (+ subtask-level `architecture.md` for "architect-planned" subtasks); appends progress to `subtask_worklog.md` (subtask-level plans; task-level plans report progress in the final message — @taskmaster records it in the ledger) |
| @developer | appends progress to `subtask_worklog.md` |
| @reviewer | findings → `review_001.md`, `review_002.md`, ... if issues; short verdict line → `subtask_worklog.md` via `proj_append_worklog` (never read it) |
| @censor | findings → `censor_001.md`, `censor_002.md`, ... if issues; short verdict line → the shared worklog via `proj_append_worklog` (never read it): `subtask_worklog.md` for commit-range reviews, the task's `worklog.md` for the task-level design review |
| @tester | appends findings to `subtask_worklog.md`; `testing_001.md`, `testing_002.md`, ... if issues |
| @investigator | `investigation_log.md`, `investigation.md` (see the team’s investigation skills) |

If no issues: write "no issues found" in the worklog (@reviewer, @censor) or
"all tests passed" (@tester) — do not create numbered files.

Range issues as LOW, MEDIUM, HIGH, CRITICAL depending on severity
(apply the team’s issue-ranking guidance).

## Bash / Command Usage

The bash tool's permission matcher allows only whitelisted single commands. A
compound (`&&`/`;`/`|`) is denied when ANY segment runs a non-allowlisted
command — e.g. `cd <dir> && grep ...` is denied because `grep` is not in the
agent's bash allowlist, while `cd <dir> && ls` and `cd <dir> && git ...` are
allowed (`cd` is an implicitly-allowed shell builtin and `ls`/`git` are
whitelisted). Heredocs (`cat <<EOF`) and most pipelines that feed `grep`/`sed`
(plus `find ... | head`) are also denied. `;`/`&&` chains of already-allowed
commands and some `| head`/`| tail` pipelines can pass. A denied command
returns "The user has specified a rule which prevents you from using this
specific tool call."

Preferred forms:
- Use the native opencode file tools `read`/`glob` (and `rg` as a single CLI
  command) instead of `cd && ...` / pipelines.
- For git: use `git -C <repo> show <rev>` / `git -C <repo> log ...` (NO pipe).
  Do NOT `cd` into the repo and do NOT pipe git output into `sed`/`grep`.
- For simple listings/searches, issue them as single commands without `|`.
- @reviewer/@censor: bash `grep` is not allowlisted, so a
  `cat <path>/build.properties | grep COMMIT_SHA` pipeline is denied; use the
  single-command equivalent `rg COMMIT_SHA <path>/build.properties` instead.
  Their bash allowlist covers `rg`/`git`/`ls`/`head`/`tail` and the native
  `read`/`glob` file tools.
- For listing task files, prefer `rg --files <dir>` / `glob` / `read` over
  `find <dir> -type f | <some disallowed filtering>`.

If you need a compound form, run each atom as a separate command instead.

## Temporary Files

Use `/tmp/opencode` for ALL temporary work (test scripts, scratch files,
reproducers, debug artifacts, etc.). NEVER use `/tmp` directly — only
`/tmp/opencode/**` is permitted by the setup. This directory is pre-created
and pre-approved.

Before writing any scratch file, decide its final location under
`/tmp/opencode/<task>/...` first and create the subdirectories as needed.
Do NOT request permission to a bare `/tmp` or `/tmp/**` path — that aliases
the whole system temp dir and is the single most common ask in the permission
log. If a tool insists on a literal `/tmp/...` scratch path, keep the work
under `/tmp/opencode/` and point the tool there (or copy the result back
afterwards); never ask for broad `/tmp` access.
