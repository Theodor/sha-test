---
name: proj-clang-format
description: Run clang-format on changed files in the llvm and jcomp repos via git-clang-format. Supports dry-run checks and applying fixes. Use when checking or fixing code formatting before committing.
---

# Clang-Format

`git clang-format` formats only the lines changed in a diff. It is used on the
**llvm** and **jcomp** repos (the OpenJDK repo does not use clang-format).

## Usage

Run it inside the repo (or with `git -C <repo>`) against a git ref:

```
# dry-run (show the diff only)
git clang-format --diff <ref>

# apply the formatting to the working tree
git clang-format <ref>
```

- `<ref>` = `HEAD~1` checks the most recent committed change; `HEAD` checks
  uncommitted working-tree changes.
- Restrict to specific files by passing them after `--`:
  `git clang-format HEAD~1 -- src/foo.cpp src/bar.cpp`.
- To check a worktree checkout, run it with `git -C <worktree path>` (resolve
  the path with `proj_env(repo="llvm", kind="worktrees")`).

## When to Use

- **@reviewer**: use the dry-run form to check clang-format compliance instead
  of manually inspecting formatting. If it reports changes, flag them in the
  review as a formatting issue.
- **@developer**: use the apply form to fix formatting issues before
  committing. Run after editing code, before `git commit`.

## Pre-Commit Gate (MANDATORY for @developer)

Before EVERY commit in the llvm/jcomp repos:
1. Apply clang-format to all changed files.
2. Re-run the dry-run check to verify zero violations remain.
3. Only commit if step 2 shows no differences.

## Review Range (for @reviewer)

When checking a subtask, run the check over the FULL commit range, not just
the latest commit: `HEAD~3` checks the last 3 commits, `HEAD~1` just the last
one. Any clang-format violation is MEDIUM severity minimum (see
`proj-issue-ranking`).
