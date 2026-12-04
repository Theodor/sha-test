---
name: proj-commit-conventions
description: "Git commit conventions for the project set: issue-tag prefixes, NFC markers, self-contained commits, amend for review fixes, and what must/must not be committed. Use when creating or reviewing commits."
---

# PROJ Commit Conventions

## Commit Message Format

```
[<TICKET>] Short description of what was done

Optional longer explanation of how and why.
```

- A task/issue tag is **required** at the start: `[<TICKET>]`
- NFC refactors must start with `[<TICKET>][NFC]`
- No line longer than 80 symbols, split lines and paragraphs if needed
- If code snippets are included into commit message, surround them with ``` ``` (on separate lines)

## Self-Contained Commits

Each commit must be:
- **Self-contained**: implements one coherent piece of functionality with tests, OR a valuable NFC refactoring
- **Single-purpose**: does exactly one thing — never mix unrelated changes

## Amend for Review Fixes

When fixing issues found in review:
- **Amend** the original commit (`git commit --amend`), do NOT create a separate commit
- Exception: if the fix is a genuinely separate concern, a new commit is appropriate

## Maximum Commits Per Subtask

No more than **3 commits** per subtask.

## What MUST Be Committed

- Source files (`.cpp`, `.h`, `.hpp`)
- Test files

## What MUST NEVER Be Committed

- Worklog files, markdown notes, investigation logs
- Build artifacts
- Any non-code, non-test files

## Bug Fix Commit Pattern

1. First commit: failing test with `XFAIL` (demonstrates the bug)
2. Second commit: fix the code, remove `XFAIL`, test passes

## Worklog Updates

After all commits are formed, update `subtask_worklog.md` with what was done.
Never erase existing worklog content — only append.
