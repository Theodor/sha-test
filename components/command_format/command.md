---
description: Run clang-format on changed files. Use /format llvm, /format jcomp, /format llvm apply, /format llvm HEAD~2, /format jcomp apply src/foo.cpp.
---

Run clang-format on changed files in the specified repo.

**Arguments**: $ARGUMENTS

Parse arguments:
- First token: repo name (required) - `llvm` or `jcomp`
- Optional `apply` keyword: if present, apply fixes instead of dry-run
- Optional commit ref: if a token looks like a git ref (starts with
  `HEAD` or contains `~` or `^`), use it as the comparison point
- Optional paths: any remaining tokens are joined with commas and passed
  as the paths filter

Only `llvm` and `jcomp` are supported - the OpenJDK repo does not use
clang-format.

Examples:
- `/format llvm` (dry-run on last commit)
- `/format jcomp apply`
- `/format llvm HEAD` (uncommitted changes)
- `/format llvm HEAD~3`
- `/format jcomp apply src/foo.cpp`
