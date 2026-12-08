---
name: proj-commit-conventions
description: "Git commit conventions for the project set: issue-tag prefixes, NFC markers, self-contained commits, amend for review fixes, and what must/must not be committed. Use when creating or reviewing commits, and when dispatching or coordinating work that will commit (load before writing the dispatch prompt)."
---

# PROJ Commit Conventions

## Commit Message Format

```
[<TICKET>] Short description of what was done

Optional: explain why; state the user-visible result (new public API, flags,
behavior); how only when non-obvious.
```

- A task/issue tag is **required** at the start: `[<TICKET>]`
- NFC (no functional change) refactors must start with `[<TICKET>][NFC]`
- No line longer than 80 symbols, split lines and paragraphs if needed
- If code snippets are included into commit message, surround them with ``` ``` (on separate lines)
- Body: no headings, no inline backticks for emphasis; a fenced code block
  is allowed only when truly necessary. Short bullet lists are fine for a
  few distinct points, but not a file-by-file changelog
- The subject and body must be **self-explanatory**: a reader with the code
  diff and the message alone can follow them. Nothing in the message may
  depend on the conversation or session that produced the change.
- **Never rely on internal session context.** Decision shorthands that are meaningless to an outside reader are forbidden — e.g. "Option A", "Option B", "as we decided", "per our discussion", "we chose X over Y", or reviewer shorthand. When a decision had alternatives, **name the alternatives and state the choice reasoning in the message**; do not leave the label unexplained. Any term or acronym used must be a standard term or be defined in the message.
- **Avoid verbosity.** State what changed and why briefly in the message. Do NOT narrate the exact code path, the precise arithmetic, the full crash/reproduction signature, or an exhaustive test enumeration — the reader has the code diff and the ticket for that detail. If tests are mentioned, keep it to one short line (e.g. "Adds a regression test").

## Self-Contained Commits

Each commit must be:
- **Self-contained**: implements one coherent piece of functionality with tests, OR a valuable NFC refactoring
- **Single-purpose**: does exactly one thing — never mix unrelated changes

## Amend for Review Fixes

When fixing issues found by @reviewer, @censor, or @tester:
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

Worklog and artifact rules live in the `proj-workflow` skill.
