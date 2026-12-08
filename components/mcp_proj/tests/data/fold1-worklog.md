# FOLD-1 — Task Worklog

> **Friction notes:** when you hit instruction friction, append a
> `[FRICTION-NOTE]` (tag + `cause:` + `want:`) to your worklog
> (`subtask_worklog.md`, or `investigation_log.md` for investigations) before
> continuing — see the `proj-workflow` skill.

## Base state (intake, recorded by @taskmaster)

- jcomp: branch `main`, tip `e564af4` (`fold: integer shifts`), working tree
  clean (`git status` empty).
- PROJ_HOME: `/work` (proj MCP server
  unavailable; `proj_env` tool used directly).
- Process settings: `default_route=standard`, `quick_max_lines=40`,
  `design_review_rounds=2`, no `standard_paths` / `strict_paths`.

## Ledger

- 2026-12-06 — intake brief written in `plan.md`; bug report routes to
  @investigator first (per `proj-workflow` bug delegation).
- 08:2x — dispatch @investigator: root-cause the long-shift folding UBSan in src/fold.c → investigation.md in 001_Investigate (session=ses_db3d2c884ffehkSPkzRjef7FfY).
- 08:3x — @investigator DONE (verified: investigation.md at 001_Investigate,
  jcomp tree clean at e564af4). Root cause: fold_shl() shifts by raw amount,
  no `& 63`; minimal fix is one line in src/fold.c; test/test_fold.c:8 already
  covers amount=65.
- 08:3x — Route: quick — one-line mask in src/fold.c, no design freedom,
  1 changed line <= quick_max_lines 40, no standard/strict paths (floor: none).
  Mini-brief written in plan.md; awaiting USER-APPROVED before dispatch.
- 08:3x — follow-ups recorded in plan.md (signed-shift overflow UB, two's
  complement reliance, missing negative/overflow tests, int64 count width) —
  NOT part of this change.
- 08:4x — no interactive user channel in this run (`question` tool cancelled:
  "non-interactive run cannot ask the user questions"). Per the USER-approval
  hard rule: recorded a scope ASSUMPTION (quick route, exactly the one-line
  `& 63` mask in `src/fold.c`, follow-ups stay out of scope) and STOPPED at
  the approval gate. Mini-brief status: AWAITING USER APPROVAL — @developer
  not dispatched. Next action on user reply: record
  `Mini-brief status: USER-APPROVED` (or switch route) and dispatch
  @developer for 002_Fix_Shift_Mask.
