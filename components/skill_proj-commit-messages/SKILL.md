---
name: proj-commit-messages
description: How to write commit messages that read like a human wrote them, not like an AI PR description. Covers a self-contained title and a short why-focused body. Use when writing or reviewing commit messages in the project set, and when dispatching work that will produce a commit message (the dispatching lead loads it first).
---

# Writing Commit Messages Like a Human

A commit message records a finished change and its motivation. It is not a
changelog, not a PR description, and not a record of the review process.

`proj-commit-conventions` covers the format (issue tag, NFC, 80 columns,
commit boundaries); this skill covers the voice: what to say, in how many
words.

## The one rule

**The title must be self-contained, and the body explains "why", not "what".**

The diff answers the routine "what"; the body explains the "why" and names
the key user-visible result (new public API, flags) a reader may grep for,
or the decision a future reader must know to revert or extend it.

## Concrete rules

1. **Title is the message.** One line, imperative/concise, self-contained:
   `Fix blocks/phis in icmp/fcmp IR generation`. A reader can act on the
   title alone.
2. **Keep the body short** (2-5 lines). It is optional — many good commits are
   title-only. Do not pad text to fill space.
3. **Body explains motivation**, references the bug/regression/issue it fixes
   or continues: `This fixes a crash introduced by [<TICKET>].`
4. **Body formatting** follows `proj-commit-conventions` (no headings, no
   inline backticks; a fenced code block only when truly necessary).
5. **No review-process noise.** Do not write "User feedback items 3-4",
   "per reviewer", "amended after review". The commit records the result, not
   the conversation.
6. **Follow project tagging** (from `proj-commit-conventions`): `[<TICKET>]`
   required, `[NFC]` for refactors, no line longer than 80 symbols.
7. **Do not restate the diff** in the body (no "Added:", "Changed:",
   "Removed:" enumeration of files or edits). That is a PR description, not a
   commit.

## Reviewer enforcement

Any violation of any rule above is an issue with severity **MEDIUM minimum**.
Gross violations (a body that is a bulleted changelog; review-process noise;
a message that restates the whole diff) are **HIGH**. Use the severity scale in
the `proj-issue-ranking` skill; never rank a comment/commit-style violation below
MEDIUM.
