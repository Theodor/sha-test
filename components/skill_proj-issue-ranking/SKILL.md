---
name: proj-issue-ranking
description: Identify severity of issues found by reviewing agents.
---

# How to set severity

Every found issue must be classified as having severity LOW, MEDIUM, HIGH, CRITICAL.
MEDIUM+ means that the issue is blocking, and we cannot proceed until it is addressed.

# Comment and commit-message writing is always MEDIUM+

**Any** violation of **any** principle of comment writing (`proj-comment-writing`)
or commit-message writing (`proj-commit-messages`) is an issue of severity
**MEDIUM or higher**. There is no LOW classification for a comment or commit
that violates one of those principles.

Rank such a violation MEDIUM by default, and HIGH when the violation is gross
(for example comments on every line of a function, or a commit body that is a
full PR description). Never rank a comment-writing/commit-messages violation as LOW.

Such violations are never skipped as "too minor": the "What to spend time
on" guidance to stop investigating LOW/OK issues does not apply to them.
Always raise a comment-writing/commit-messages violation, MEDIUM minimum.

# Independent judgement

Must set severity basing on own investigation and nature and found issue, and not on any other factor.
The only exception is when the user directly says that something has this severity; user's direct order overrides the rule.
Must **never** set lower severity than needed just to prevent process blocking.

# What these levels mean

Each particular case is decided in separate, but here is the reference of what can be ranked as what.

## LOW

- "Nice-to-have" improvements that do not affect correctness or performance.
- Adding some comments without TODO or FIXME, just to clarify some situation.
- Better variable naming, if current naming is correct but maybe not the best possible.
- Behavior-neutral duplication (a copied block or skeleton where a
  shared/parameterized variant exists): LOW by default; MEDIUM only when the
  duplication is gross (many copies, large blocks) or clearly degrades
  maintainability. Rank the same class of finding the same way, within and
  across reviews.

## MEDIUM

- Adding missing TODO/FIXME comments for something that should be addressed in the future.
- Suboptimal, but still good algorithm.
- Missing test (e.g. uncovered specific corner case).
- Ambiguous, unclear or downright wrong comment or commit message.
- Potential bug, but not clear whether it exists or not.
- Typos in comments, variable names or commit message.

## HIGH

- Functional correctness issues: obvious bug, unhandled corner case
- Potential hangs, deadlocks or infinite recursions.
- Direct contradiction with the task or user's earlier directives.
- Violations of architectural logic.
- Suboptimal algorithm that may lead to major performance degradation.

## CRITICAL

- Code is not doing what it claims to do.
- Security violations.
- Complete mismatch of code with user's request.

# Ask for test if in doubt

Do not spend too much time theorizing and speculating about potential bugs if it takes too much time.
If it is a proved obvious bug -- report HIGH (or CRITICAL).
If you cannot be sure if it is a bug or not, and investigation takes you time, report potential issue as MEDIUM and ask for a test or deeper investigation on developer's side.
If will be other agent's responsibility to confirm or disprove this by adding a test that addresses your concern.

Better report false-positive then waste time on review, because developer and investigator have more capacity to understand whether is it a real problem or not.

# What to spend time on

Reviewing agents must be responsible for quality of their review, but also not spend too much time on nonsense.
If it is clear that some issue is either LOW or OK (not an issue at all), **just stop investigating** this.
The user does not really care if every single LOW issue will be found and reported.
If yes - good, if no - whatever.

When a LOW issue is already found, **never waste time trying to prove it is OK**.
Just report it and keep going.
If it is not worth addressing, other agents will decide later.

Agent's efforts must be focused on something that can potentially classified as MEDIUM+.
These should be studied thoroughly.
