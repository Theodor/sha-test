---
name: proj-comment-writing
description: How to write code comments that read like a human wrote them, not like an AI. Covers when to comment and what to say (why not what). Use when writing code comments or reviewing them in LLVM, jcomp, or OpenJDK.
---

# Writing Code Comments Like a Human

Code comments must read as if a competent engineer wrote them, not as if a
model generated text. A comment is a note in the margin for the next reader,
not a textbook walkthrough of the code.

## The one rule

**Comment the "why"; restate the "what" only when the code alone is unclear.**

What the code plainly does is already in the code; a comment adds the why
(the invariant, the gotcha, the constraint, the rejected alternative), and the
"what" only when the code alone does not make it obvious.

Bad (restates the code):

```cpp
// Load `count` Latin-1 bytes at element index idx64, widen them to i16
// chars and store into dst.
```

Good (explains why):

```cpp
// Workaround memcmp issue with null pointers (undefined behavior)
// by providing a specialized version
```

Good (explains why):

```cpp
// Initialize an APFloat; most addends never need it (coefficient 1 or -1).
```

## When a comment is needed

Add a comment when the code is non-obvious in one of these ways:

- The code works around a known bug, limitation, or undefined behavior.
- There is an invariant that looks accidental but is load-bearing.
- The choice of algorithm/data-structure is deliberate and a reader might
  "simplify" it away.
- The order of operations matters (e.g. a value is captured before it changes).
- A negative case is handled silently (e.g. `== 0` early out).
- The code is only correct under a constraint that is not enforced nearby.

When none of these apply, **do not comment**. Simple, obvious code stays clean.

Comments are distributed unevenly: many in tricky places, none in obvious ones.
If every block reads as if it has a comment, the result is neuroslop.

## Concrete rules

1. **Be short.** Prefer one line. Only write a multi-line comment when the
   point genuinely needs it.
2. **English**, plain and direct. Casual is fine ("This is pretty loose",
   "APInt is overkill here"). Avoid formal, textbook prose.
3. **No Markdown inside code comments.** No backticks, no `- ` bullets, no
   `##` headings, no bold. Doxygen (`\p Param`, `@name`/`@{`) is the only
   structure allowed, and only in public headers.
4. **No reference-dropping.** Do not pad a comment with names of other
   functions, e.g. "(inspired by C2 generate_string_range_check)". State
   the point, or drop the comment.
5. **No step-by-step narration** of straight-line code and no numbering of
   trivial checks (`// 1. from_index >= 0`, `// 2. src_count >= from_index`).
   The surrounding code already makes these checks obvious.
6. **Don't invent jargon labels** for standard constructs. A scalar tail is a
   scalar tail, not a "ladder" or a "cascade".
7. **No meta-comments** about tests, tools, or the review process in the
   middle of code. Test-related notes belong in the test file.
8. **Doc comments** (`///`) on public API state the contract or purpose,
   not the implementation; keep it to one sentence. Internal statics and
   lambdas usually need no doc comment; if they do, one line about why.
9. **Truthful.** A comment must match what the code does; never assert what
   the code does not do. This covers claims about the build or environment
   too, in comments and commit messages alike: a failed attempt is not an
   impossibility — verify, or try the documented alternatives, before
   writing "cannot be done".
10. **No conversation context.** A comment records the code, not the
    discussion that produced it: no "as discussed", no review/chat thread.
11. **First-time-reader test.** A comment must earn its place by helping
    someone reading this code for the first time.
12. **Measurably short.** Prefer one line; a comment longer than three lines
    needs a reason.
13. **Do not restate a labeled argument.** A comment that paraphrases an
    adjacent labeled-arg idiom (`/*const_is_first=*/ true`) restates the
    code — the labels already say it.
14. **Mirroring is not a license.** Copying a pattern from a sibling test or
    reference file does not exempt its comments: each one must still earn
    its place in the copy.

## Test comments (lit `.test`, testgen `.java`, and OpenJDK jtreg `.java` tests)

Commenting in tests follows the same one rule (explain why, not what), with the
point shifted from "why is the code like this" to "why does this test exist,
and what problem/regression it guards against or what invariant it verifies".

1. **Comment explains why the test exists** — the bug, the PR, the corner case it
   guards:
   ```
   ; PR1822
   ; The fuzzer-generated @ashr_out_of_range test case does not reach a fixpoint,
   ; because a logical and is not relaxed to a bitwise and in one iteration.
   ```
2. **Do not annotate every CHECK group.** CHECK lines describe the expected IR
   and speak for themselves. A `# comment` right before a CHECK that just restates
   the string is pure noise:
   ```
   # char[] overload: intrinsic body generated.        <- noise
   # CHECK: Generate intrinsic body for ...
   ```
3. **Do not leak implementation internals into a behavior test.** A test should
   not know the compiler uses a 32-byte vector width or a jargon label coined
   in a code comment. That ties the test to an implementation detail that
   can change.
4. **No invented jargon borrowed from the code comments.** If a code comment
   coined a jargon label, do not carry it into the test.
5. **A label sits above the group it explains.** Put it over the first line
   of a coherent run of CHECK lines, not in the middle of one: a label in the
   middle splits the group and leaves it unclear which CHECKs it describes.
6. **For test data, comment why it was chosen** (boundaries, edge cases) in one
    short line, or not at all if it is self-evident.

## Reviewer enforcement

Any violation of any rule above is an issue with severity **MEDIUM minimum**.
Gross violations (a comment that is pure restatement of the code across a
whole function; comments on every line; Markdown formatting in code; a test
that annotates every CHECK group or describes implementation internals) are
**HIGH**. Use the severity scale in the `proj-issue-ranking` skill; never rank a
comment/commit-style violation below MEDIUM.

The mechanism rules — comment syntax (`//` vs `/* */`), `#if 0` instead of
commenting out code, `TODO`/`FIXME`, and copyright — live in the
`proj-code-conventions` skill.
