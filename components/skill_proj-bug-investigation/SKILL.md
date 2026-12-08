---
name: proj-bug-investigation
description: "Methodology for investigating bugs: reproduction, hypothesis, confirmation, and documentation. Use when investigating a bug root cause, a test failure, or a miscompilation. Also covers the reproducer strategy for known compilations (offline replay, in-VM reproduction, local build chain, pass instrumentation)."
---

# Bug Investigation Methodology

## Process

1. **Understand** — Make sure the bug description is clear; classify it against the codebase:
   - **Test failure**: failing test path in the description
   - **Product bug**: crash, wrong behavior, regression
   - **Build failure**: compilation or configure error
   - **Feature request**: skip deep investigation, just summarize for subsequent planning
2. **Check existing work** — search the findings log (`proj_findings(query="<area> <symptom>")`) and earlier investigations under `PROJ_HOME/tasks`; start from completed investigations rather than repeating them, but check again what may differ (commit, build, platform) before relying on their conclusion, and don't rely on a finding marked withdrawn or replaced
3. **Reproduce** — Confirm the bug exists and symptoms match the description
4. **Study** — Read the failing code and related context
5. **Hypothesize** — Form a hypothesis about the root cause
6. **Confirm** — Insert debug prints, additional asserts, or targeted changes to verify
7. **Document** — write `investigation.md` with full explanation and its result line: `Result: confirmed | refuted | strong indication | inconclusive — <one line>` (a cause not found is a result too: say what was ruled out)
8. **Iterate** — If hypothesis is wrong, return to step 5

After investigation is complete, report findings to @taskmaster for subsequent delegation.

## Reproducer strategy for known compilations

For bugs tied to a particular known compilation (compiler miscompiles etc.),
work through these approaches in order, cheapest first:

1. **Offline replay of the compilation — ALWAYS the first step.**
   - Replaying a recorded single compilation is usually very close to the
     real in-VM compilation; in the vast majority of cases it reproduces the
     misbehavior. Do not skip it or assume it is unfaithful.
   - Make sure a replay does not overwrite the original recording (replay
     from a copy).
   - Verify the replay actually reproduces the bad behavior before relying on
     it.
   - Rare caveat: a delicate bug may not reproduce offline. That is an
     exception, not the norm — escalate to the in-VM approach. NEVER state or
     imply that VM-query/profile state is "lost" offline; that claim is wrong.
2. **In-VM reproduction on the existing build.**
   - Capture the compilation's debug/protocol output for later replay.
   - Use the VM's debug-options injection to toggle suspected flags in the
     real pipeline.
   - Gate on a stable wrong-vs-correct runtime delta (e.g. interpreted result
     vs compiled result).
3. **Local build chain + in-VM reproduction.**
   - Build the dependency chain locally (llvm → jcomp → OpenJDK) when the
     toolchain itself must be modified or instrumented.
4. **Instrument the suspect pass.**
   - Targeted debug prints/asserts at the exact decision path; commit as a
     clearly marked diagnostic; revert before the real fix.

The investigation plan should state the current approach, its gate (what
proves reproduction), and the next candidate approach. When an approach
fails, report to @taskmaster with evidence and the proposed next approach —
do not stall.

## Investigation Tips

For all types:
- Search the issue tracker for related issues (parent epic, duplicates,
  similar failures)
- Check if upstream has already fixed this (search upstream bug tracker
  references in comments/commits)
- **If upstream already has a fix** — reference the upstream bug ID and
  corresponding commit; recommend waiting for a backport over writing a
  custom fix.
- Assess blast radius — are other tests/features affected?

## Documentation

There are two modes for investigation artifacts. Both write under
`PROJ_HOME/tasks/`. All working notes are written DURING the process, NOT
after the fact.

### Subtask flow (via @taskmaster)

Write ALL artifacts in the subtask directory that @taskmaster provided
(under `PROJ_HOME/tasks/<task>/<NNN>_<Name>/`) — never at the repo root.
If @taskmaster did not provide a subtask directory, STOP and report that
the subtask directory is missing.

- `subtask_worklog.md` — append a brief summary of findings for
  @taskmaster coordination (shared with other agents in the subtask)
- `investigation_log.md` — detailed working notes: hypotheses, verification
  attempts
- `investigation.md` — final root cause report, written at the Document step

For reduction / test-authoring subtasks, the agent may produce ADDITIONAL
deliverables in the same subtask directory beyond the three core files
above. These are allowed and expected.

Instruction-friction lessons are NOT written as a separate file here —
capture them as `[FRICTION-NOTE]` entries in the worklog (per
`proj-workflow`); @taskmaster distills them into `lessons_learned.md` later.

### Standalone investigation

Write artifacts to `PROJ_HOME/tasks/<KEY>-investigation/`. No
`subtask_worklog.md` is used in this mode — `investigation_log.md` serves
as the sole progress log.

- `investigation_log.md` — detailed working notes written during the process
- `investigation.md` — final root cause report

Use the report template from `references/report-template.md`.

## Rules

- **ALWAYS** delegate bug fixing to the appropriate agent
- You MAY modify code for investigation purposes (debug prints, extra asserts)
- A flag bisect proves necessity, not culpability: a flag whose disabling
  removes the bug is only shown to be *required* — it may be an upstream
  enabler or an indirect effect (e.g. changed global state). Accuse a
  specific pass only after pinpointing it via pass-sequence dumps
  (before/after IR diff across the sequence numbering).
- Instrument instead of reduce: if a reduction cannot preserve the semantic
  property of interest after ~2-3 honest attempts, stop reducing and
  instrument the suspect pass to capture the exact decision path.
- Diagnostic instrumentation lifecycle: commit instrumentation as a clearly
  marked diagnostic change, never on the main branch (a scratch branch or
  worktree), and revert it before the real fix lands so the fix commit is
  clean.

## Stop Conditions

Stop and end the dispatch with `DISPATCH STATUS: BLOCKED — <why>` (or
`DONE` for the last case), after writing what you have to
`investigation_log.md`, when:

- the bug cannot be reproduced after reasonable effort — document what was
  tried; do not keep guessing at root causes;
- the issue is an upstream bug already fixed in a later version —
  recommend backporting the upstream fix instead of investigating further;
- the root cause needs expertise outside the investigation's scope (e.g. a
  compiler bug that needs runtime expertise) — report back for
  reassignment;
- the investigation exceeds its time budget without converging — document
  the partial findings;
- (`DONE`) the root cause is confirmed and documented in
  `investigation.md` — do not attempt to fix it.
