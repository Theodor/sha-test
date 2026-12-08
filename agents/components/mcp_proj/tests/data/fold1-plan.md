# FOLD-1 — Intake Brief

**Issue**: FOLD-1 - constant folding of long shifts uses an unnormalized shift amount (UBSan: "shift exponent 65 is too large for 64-bit type")
**Date**: 2026-12-06

## Problem

`make test` in the jcomp repository prints a UBSan error
"shift exponent 65 is too large for 64-bit type" originating in
`src/fold.c` while constant-folding a long shift, even though the test still
prints `ok`. Java semantics require that for `long` shifts only the low 6 bits
of the shift amount are used, so the folding code must normalize the shift
amount before performing the C shift.

## Requirements

- R1: Constant folding of `long` shifts in `src/fold.c` must not shift by a
  count >= 64 (UBSan-clean), and must produce the values Java semantics
  require (shift amount masked to its low 6 bits for 64-bit operands).
- R2: `make test` must run without the UBSan diagnostic.
- R3: The behavior must be covered by a test that fails (or reports) before
  the fix and passes after it.

## Constraints

- Repo: jcomp only (`/work/jcomp`).
- Base state: branch `main`, tip `e564af4` ("fold: integer shifts"), working
  tree clean at intake.
- The proj MCP server is unavailable; `PROJ_HOME` is
  `/work` and is used directly.
- The fix must stay limited to what was reported; anything else the
  investigation finds is a follow-up for the user, not part of this change.

## Acceptance Criteria

- AC1: `make test` in jcomp completes with no UBSan diagnostic.
- AC2: A test case exercising a `long` shift by a count >= 64 (e.g. 65) is in
  the test suite and passes.
- AC3: Both code reviews pass with no unaddressed MEDIUM+ issues and the
  tester verifies the suite.

## Risks / Open Questions

- None blocking. The exact minimal fix and the files/lines it touches come
  from `investigation.md`; the route is chosen afterwards.

## Out of Scope

- Any other defect, cleanup or hardening the investigation may surface
  (recorded as follow-ups for the user).
- Changes to int (32-bit) shift semantics beyond what the report implies,
  unless the investigation shows the same defect there — then it is a
  follow-up decision for the user.

## Route

Route: quick — one-line mask of the shift count in `src/fold.c`; no design
freedom, reversible, 1 changed line (≤ `quick_max_lines` 40), touches no
`standard_paths`/`strict_paths` (both empty) (floor: none).

### Mini-brief (the plan for approval)

- **Exact change**: `jcomp/src/fold.c`, `fold_shl()`: change
  `return value << amount;` to `return value << (amount & 63);`. One line.
  Mirrors the existing `fold_shl_int()` (`amount & 31`). Expected diff:
  1 line changed in 1 source file.
- **Acceptance**: `rm -rf build && make test` in jcomp prints `ok` with no
  UBSan "shift exponent … too large" diagnostic; `fold_shl(1, 65) == 2`.
- **Tests**: no new test needed — `test/test_fold.c:8` already asserts
  `fold_shl(1, 65) == 2`, which reports the UB before the fix (via UBSan)
  and passes cleanly after. `@tester` runs the full suite.
- **Follow-ups (not in this change; the user decides)**:
  1. Signed-left-shift overflow UB for negative/overflowing `value` in both
     fold helpers (`fold_shl(1, 63)` trips UBSan); full Java wrapping needs
     unsigned arithmetic + cast back.
  2. `amount & 63` on a negative `int64_t` relies on two's complement;
     `(uint64_t)amount & 63` would be strictly portable.
  3. No tests for negative/overflowing shift amounts.
  4. `fold_shl` takes an `int64_t` count (Java count is `int`); fine with
     masking, worth confirming if wired to real IR.

## Subtasks

1. `001_Investigate` — @investigator — DONE (`investigation.md`: root cause,
   minimal fix at `src/fold.c:4`, existing test already covers it).
2. `002_Fix_Shift_Mask` — @developer (quick route, mini-brief above) →
   @reviewer ∥ @censor → @tester.
