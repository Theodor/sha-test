---
name: proj-test
description: "Test procedures for LLVM, jcomp, and OpenJDK: lit/FileCheck tests, jtreg, test scoping, XFAIL rules. Use when writing, running, or regenerating tests."
---

# Test Procedures

## Running Tests

Resolve paths and flavors with `proj_env()`, then run the project's own test
driver as an ordinary shell command:

- **LLVM / jcomp**: `lit` over the test suite (from the build directory, e.g.
  `ninja check`, or running `llvm-lit`/`lit` on the relevant test directories).
- **OpenJDK**: `jtreg` through the JDK build system (`make test`).

Test output should be captured to a log file under `$PROJ_HOME/.proj/logs/`
and inspected after the run.

## Stop Conditions

Stop, record what you found in your log, and end the dispatch with
`DISPATCH STATUS: BLOCKED — <why>` when:

- a test failure appears unrelated to the current change — report it, do
  not try to fix it (unless the failure is in scope);
- the test infrastructure itself is broken (build system or test tooling
  error) — report the infrastructure issue;
- a single test runs unreasonably long (e.g. > 10 minutes for one lit
  test) — report it instead of waiting indefinitely. Full suites are not
  covered by this rule: a full jtreg run can legitimately take hours.

## Test Scope Decision Guide

| Change type | Minimum test scope |
|-------------|--------------------|
| NFC refactoring, stats, debug prints | verify the project compiles only |
| Transformation/behavior change | the affected component's tests + dependent tests |
| Analysis or fundamental structure change | full test suite in the relevant flavors |

The @tester agent is responsible for running full test suites in all relevant
flavors.

## Writing Tests

- Every non-NFC patch must have tests
- Test directory structure must be logical and follow project conventions
- LLVM and jcomp tests use **lit format** (`.ll` or `.mir` files with `RUN:`
  and `CHECK:` lines)

### LLVM tests

- lit/FileCheck tests under the LLVM test tree, driven by `opt`
- FileCheck expectations can be regenerated with `update_test_checks.py` /
  `update_analyze_test_checks.py`

### jcomp tests

- lit tests under the jcomp test tree
- expectations can be regenerated with the project's own update script

### XFAIL Rules

XFAIL is allowed ONLY when:
- The test crashes or otherwise stably misbehaves
- This is expected
- We plan to fix it in the future

## Bug Fix Test Pattern

1. First commit: add failing test with `XFAIL: *`
2. Second commit: fix the bug, remove XFAIL, test should pass

## Optimization Test Pattern

- Positive tests: transformation works as expected
- Negative tests: transformation correctly does NOT apply
- Optional: FIXME/TODO tests for known limitations (only if non-critical)

## Required Coverage

- Different configurations (compressed/uncompressed pointers)
- Different CFG patterns: linear code, branches, simple loops, nested loops,
  loops with branches, sibling loops, irreducible CFG
- All relevant flavors (typically fastdebug and release)
