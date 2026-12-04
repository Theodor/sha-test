---
name: proj-test
description: "Test procedures for the llvm, jcomp and OpenJDK repos: lit format, jtreg, test scoping, XFAIL rules. Use when writing, running, or regenerating tests."
---

# PROJ Test Procedures

## Stop Conditions

- If a test failure appears unrelated to the current change, STOP and
  report it — do not attempt to fix it yourself (unless the failure is
  in scope)
- If the test infrastructure itself is broken (build system or test tooling
  error), STOP and report the infrastructure issue
- If a test takes an unreasonably long time (e.g., > 10 minutes for a
  single lit test), report it rather than waiting indefinitely

## Running Tests

Run the test suites for the repo under test - lit for
LLVM/jcomp, jtreg for OpenJDK. Resolve paths and flavors from the repo
components' configuration (`components/repo_*/repo.yaml`) before
running.

## Test Scope Decision Guide

| Change type | Minimum test scope |
|-------------|--------------------|
| NFC refactoring, stats, debug prints | Verify project compiles only |
| Transformation change | full llvm + jcomp suites |
| Analysis or fundamental structure change | full llvm + jcomp suites |

## Writing Tests

- LLVM and jcomp tests use **lit format** (`.ll` or `.mir` files with `RUN:` and `CHECK:` lines)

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

- Different types (compressed/uncompressed pointers)
- Different CFG patterns: linear code, branches, simple loops, nested loops, loops with branches, sibling loops, irreducible CFG
- All relevant flavors (typically fastdebug and release)
