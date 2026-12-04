---
name: proj-bug-investigation
description: "Methodology for investigating bugs and issues: reproduction, hypothesis, confirmation, and documentation. Use when investigating a bug root cause, an issue, or a test failure."
---

# Bug Investigation Methodology

## Process

0. **Understand** — Make sure the bug description is clear, then classify based on the issue info and the codebase:
   - **Test failure**: failing test path in description or comments
   - **Product bug**: crash, wrong behavior, regression
   - **Build failure**: compilation or configure error
   - **Feature request**: skip deep investigation, just summarize for subsequent planning
1. **Check existing work** - check for earlier investigations of the same problem in `PROJ_HOME/tasks`; don't redo completed investigations
2. **Reproduce** — Confirm the bug exists and symptoms match the description
3. **Study** — Read the failing code and related context
4. **Hypothesize** — Form a hypothesis about the root cause
5. **Confirm** — Insert debug prints, additional asserts, or targeted changes to verify
6. **Document** — If confirmed, write `investigation.md` with full explanation
7. **Iterate** — If hypothesis is wrong, return to step 4

After investigation is complete, report findings for subsequent delegation.

## Investigation Tips

For all types:
- Search the issue tracker for related issues (parents, duplicates, similar failures)
- Check if upstream has already fixed this (search OpenJDK bug tracker references in comment/commits)
- **If upstream already has a fix** — reference the upstream bug ID and corresponding commit; recommend waiting for backport over writing a custom fix.
- Assess blast radius — are other tests/features affected?

## Documentation

### `investigation_log.md` (written during the process)

All intermediate steps, hypotheses, and verification attempts — written as you go, NOT after the fact.

### `investigation.md` (final report)

Structured root-cause report. The report goes to:
- **Subtask directory** during normal task flow
- **`PROJ_HOME/tasks/<KEY>-investigation/investigation.md`** for standalone tracker investigations

For tracker issues, use the report template from `references/report-template.md`

## Rules

- **ALWAYS** delegate bug fixing rather than fixing it here
- You MAY modify code for investigation purposes (debug prints, extra asserts)

## Stop Conditions

- If the bug cannot be reproduced after reasonable effort, STOP and
  document what was tried — do not keep guessing at root causes
- If the investigation reveals the issue is an upstream bug already fixed
  in a later version, STOP and recommend backporting the upstream fix
  rather than investigating further
- If the root cause requires expertise outside the investigation's scope
  (e.g., a compiler bug requiring runtime expertise), STOP and report back
  for reassignment
- If you have confirmed the root cause and documented it, STOP — do not
  attempt to fix it. Fixing is not part of the investigation.
- If the investigation exceeds the time budget without convergence,
  document partial findings and STOP
