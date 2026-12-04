---
name: proj-code-conventions
description: "Coding conventions for the project set: clang-format, deterministic container ordering, TODO/FIXME rules, comment language, and LLVM layering. Use when writing or reviewing code in llvm, jcomp, or openjdk."
---

# PROJ Code Conventions

## Deterministic Behavior

Compiler-visible behavior (IR output, debug print order) MUST be deterministic.
If output depends on traversal order of containers with undefined order (`std::set`, `std::map`, etc.), that is a BUG.
Fix by using containers with deterministic traversal order.

## clang-format

All code is formatted with `clang-format` per project conventions. Use the `proj-clang-format` procedure to check and apply formatting - only **llvm** and **jcomp** repos are supported. See the `proj-clang-format` skill for details.

## Comments

- Written in **English**
- Detailed but not verbose
- Good comments explain "why", not just "what"
- Diagrams and pictures are welcome

## TODO and FIXME

| Marker | When to use |
|--------|------------|
| `TODO` | Improvement possible but out of scope for current subtask |
| `FIXME` | Real or potential bug, not critical for current subtask |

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

Ideally all functions fit on screen (~80 lines). Decomposition must remain logical and understandable.
