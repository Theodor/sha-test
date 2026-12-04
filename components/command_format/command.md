---
description: Run clang-format on changed files. Use /format llvm, /format jcomp, /format llvm apply, /format llvm HEAD~2, /format jcomp apply src/foo.cpp.
agent: developer
---

Run clang-format on changed files in the specified repo.

**Arguments**: $ARGUMENTS

Parse arguments:
- First token: repo name (required) — `llvm` or `jcomp`
- Optional `apply` keyword: if present, apply the fixes (default is a
  dry-run that only shows the diff)
- Optional commit ref: if a token looks like a git ref (starts with `HEAD`
  or contains `~` or `^`), use it as the ref to compare against (default
  `HEAD~1`)
- Optional paths: remaining tokens (after the repo, `apply`, and the ref)
  are passed after `--`

Resolve the repo path with `proj_env(repo="<repo>")`, then run
`git clang-format` inside it:
- dry-run: `git clang-format --diff <ref>`
- apply: `git clang-format <ref>`
- with paths: append `-- <paths>`

Only `llvm` and `jcomp` are supported (the OpenJDK repo does not use
clang-format).

Examples:
- `/format llvm` → dry-run on the last commit
- `/format jcomp apply` → apply the fixes
- `/format llvm HEAD` → uncommitted working-tree changes
- `/format llvm HEAD~3` → the last 3 commits
- `/format jcomp apply src/foo.cpp` → apply to one file
