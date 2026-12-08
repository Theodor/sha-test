---
name: proj-code-conventions
description: "Coding conventions: clang-format, deterministic container ordering, comment and naming conventions, copyright rules, TODO/FIXME/BUG rules, and LLVM layering. Use when writing or reviewing code in LLVM, jcomp, or OpenJDK."
---

# Code Conventions

## Deterministic Behavior

Compiler-visible behavior (IR output, debug print order) MUST be deterministic.
If output depends on traversal order of containers with undefined order
(`std::set`, `std::map`, etc.), that is a BUG.
Fix by using containers with deterministic traversal order.

## clang-format

All C/C++ code is formatted with `clang-format` per project conventions.
Use `git clang-format` to check and apply formatting — only the **llvm** and
**jcomp** repos are supported. See the `proj-clang-format` skill for full
details.

## Comments

- Diagrams and pictures are welcome
- Prefer lists over long and complex "a, b, c" sentences
- Use `//` for general commentary — single-line comments are standard for
  modern C (C99+) and C++
- Use `/* */` for inline parameter clarifications
- Never use comments to deactivate code — use preprocessor directives
  (`#if 0`) instead
- Document C/C++ specific anomalies
- When a raw pointer is passed, clarify who owns it and is responsible for
  freeing it (ownership and memory transfer)
- The full rules and the neuroslop patterns to avoid live in the
  `proj-comment-writing` skill; the syntax and deactivation rules stay in this
  skill. Any violation of its principles is MEDIUM+.

## Naming

jcomp and LLVM projects use different variable/field/method naming
conventions — explore the neighboring code in the target project first.

## Copyright

Applies only to files the project owns — do not touch upstream copyright
headers.

- New owned file → the copyright uses the current year
- Modified owned file → the copyright contains a range of years from the
  year the file was created to the current year

## TODO and FIXME

| Marker | When to use |
|--------|------------|
| `TODO` | Improvement possible but out of scope for current subtask |
| `FIXME` | Real or potential bug, not critical for current subtask |
| `BUG` | Marks a known bug at this location (documented, awaiting fix) |

- Add `TODO` unit tests with explanation of what could be improved
- Add `FIXME` unit tests with `XFAIL: *` or `REQUIRES: asserts`

## STATISTIC and LLVM_DEBUG

When developing new optimizations:
- Add `STATISTIC` counters to track successful transformations
- Add `LLVM_DEBUG` prints for debugging

## LLVM Layering

Dependencies must not violate LLVM's layering:
- IR cannot include Analysis or Transform headers

## Function Size

Ideally all functions fit on screen (~80 lines). Decomposition must remain
logical and understandable.
