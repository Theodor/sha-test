---
name: proj-review-checklist
description: "Review criteria for PROJ projects. Covers the @reviewer code-review checklist and the @censor checklists: architecture review of implemented code, pre-code design review of `architecture.md`, and design-conformance review of the implementation against the approved plan. Use when reviewing code changes, reviewing a design document, or performing architectural review."
---

# PROJ Review Checklist

## @reviewer Checklist

- [ ] Commit message is clear and accurately describes the change
- [ ] Commit message and code comments are self-contained and do not rely on internal session context (e.g. "Option A", "as we decided") — understandable from the ticket + code diff alone. If options were compared, the alternatives and the reasoning are stated in the message/comment
- [ ] Avoid verbosity: commit message and code comments state briefly what changed and why, and do not restate the code path, narrate exact arithmetic, or enumerate an exhaustive test/crash-detail list
- [ ] NFC commits have `[NFC]` in the message
- [ ] Bug fix commits have a test that changed from XFAIL to Passed
- [ ] Improvement commits have tests demonstrating the improvement
- [ ] Resolved TODO/FIXME markers are removed or updated
- [ ] **MANDATORY** clang-format compliance — run
  `git clang-format --diff <ref>` on the FULL commit range of
  the subtask (e.g., `HEAD~3` to check the last 3 commits, or
  `HEAD~1` for just the last commit). Check ALL commits in the
  subtask, not just the latest. Any clang-format violation is MEDIUM
  severity minimum (CI enforces clang-format as an error — violations fail
  the pipeline). See the `proj-clang-format` skill.
- [ ] Patch does one thing — no unrelated changes mixed in
- [ ] Coding standards are followed
- [ ] `.h`/`.cpp` file pairs are in correct directories
- [ ] No illegal dependencies (layering: IR must not include Analysis/Transform headers)
- [ ] Variable/function/class names are sane, follow code conventions, and
  correspond to their purpose
- [ ] Comments: WALK every comment added in the diff under review
  (rules: `proj-comment-writing`; violation is MEDIUM minimum)
  - [ ] Enumerate every comment the diff adds — none skipped
  - [ ] Judge each: why-not-what, short, placed only where needed,
    truthful (including claims about the environment)
  - [ ] No labeled-arg restating call-site comments; no inherited
    restating prose in mirrored code
  - [ ] Obvious hunks are comment-free
  - [ ] Count the lines of every added comment block (`awk`/`wc`, not
    eyeball); a block longer than 3 lines must carry a real why/contract
    — state it, or rank the comment MEDIUM for length
- [ ] Commit message: WALK it mechanically against
  `proj-commit-conventions`/`proj-commit-messages`
  (violation is MEDIUM minimum)
  - [ ] Tag present; title self-contained
  - [ ] EVERY line <=80 columns — verify with `awk`/`wc` (see the bash
    allowlist), do not eyeball
  - [ ] Body is why-only: no changelog enumeration, no review-process noise
  - [ ] Body carries the change's CENTRAL why: name each load-bearing design
    decision, constraint or contract the diff encodes; when the core of the
    change is a design decision or contract, it belongs in the body, not only
    in code comments
- [ ] Each WALK's per-item verdicts (file:line, verdict, one-phrase
  reason) are transcribed into the review artifact (`review_*.md`) —
  a WALK must be auditable, not only performed
- [ ] Neither comments nor commit message refer internal intermediate md docs
  (e.g. architectural plan), user's task or other artifacts that exist outside
  of code base. Commit is understandable to a person who has access only to
  code base.

## @reviewer Code Simplification Recommendations

The reviewer must also look for situations where code can be written more
simply (at least Medium priority):
- [ ] An upstream check already guarantees a downstream condition — remove the downstream check
- [ ] Something is checked that is always true in this context — replace with an assert
- [ ] An existing utility could be used instead of writing by hand
- [ ] Algorithmic improvements: same algorithm with lower asymptotic complexity
- [ ] PatternMatch can be used instead of manually dissecting complex constructs

## @censor Checklist

- [ ] Read `change_map.md` in the subtask folder: the size and files match the plan; for each rule it lists as touched, state in your review whether the change keeps it (`INV-n: kept — <why>`) or breaks it (a MEDIUM+ issue); a change across repositories follows the design's `Contract between repositories`
- [ ] Patch does exactly what the task requires — no extra functionality
- [ ] No functionality that shouldn't be there
- [ ] LLVM architecture and coding principles are preserved
- [ ] Code is minimal — no removable chunks
- [ ] Algorithm complexity is not exponential; ideally linear or sublinear
- [ ] Functions are not too large (ideally < 80 lines); decomposition remains logical
- [ ] Layering is preserved (IR doesn't include Analysis/Transform)
- [ ] Commit messages and code comments do not rely on internal session context (e.g. "Option A", "as we decided") and are understandable from the ticket + code diff alone
- [ ] Avoid verbosity: commit messages and code comments aid comprehension in a short note and do not restate the code or narrate investigation/detail
- [ ] If code claims to handle a specific situation, all conditions are met and no unnecessary ones are checked

## @censor Design Review (pre-code — task-level `architecture.md`)

The `@censor` role doc (`censor.md`) states the dispatch trigger and the
isolation rationale for these checks.

Run BEFORE the user sees the design and before any implementation. Review
subject: the task-level `architecture.md`, never the code. Write the
artifact (`censor_NNN.md`) in the TASK directory; append a one-line verdict
to `worklog.md` via the `proj_append_worklog` tool (append-only, without
reading the worklog — see review isolation). (For a task-level design run
no `subtask_worklog.md` exists — the TASK directory and its `worklog.md`
are the artifact and verdict destinations; the Output Format below carves
this exception.)

- [ ] Every requirement and acceptance criterion from the intake brief (top
  of `plan.md`) is covered by the design
- [ ] The approach is correct — the design will actually solve the problem
- [ ] Minimal: no functionality beyond the requirements
- [ ] Code placement is right; layering and conventions respected; no
  illegal dependencies
- [ ] Plan steps ordered; each small enough to review; each with its tests
- [ ] Every requirement covered by at least one plan step
- [ ] Steps map to at most 3 reviewable commits
- [ ] Test strategy matches the change type; XFAIL-first for bug fixes
- [ ] Design-level risks identified with mitigations
- [ ] The document is compact and presentable — ready for the USER's plan
  review

Severity calibration: missing requirement = HIGH; unexecutable plan step or
missing per-step tests = MEDIUM; over-design = MEDIUM; placement or
layering violation = MEDIUM+; cosmetic = LOW.

## @censor Design Conformance (implementation vs the approved plan)

Part of the regular post-implementation @censor review: compare the
implementation (the commit range) against the FINAL, user-approved
`architecture.md`. Full checklist:
`references/conformance-checklist.md` — plan coverage, requirements
coverage, component match, code placement, no unplanned functionality, no
dropped design elements, documented deviations, testing strategy. Verdict
per item: conforms / deviates (documented) / missing / unplanned.

## @censor: Do NOT Waste Time Checking

These are responsibilities of other agents, do not spend your time verifying:
- Code formatting, brace/parentheses placement
- Variable/function/class naming style
- FIXME/TODO markers

## @censor Improvement Suggestions

At each review, @censor should also propose NFC improvements that could be separate patches:
- Code reduction opportunities
- Comment improvements
- Architectural redesign for better modularity
- Feature toggles: any functionality that can be option-controlled SHOULD be option-controlled

At least one censor issue must exist for you to say things are not good.
All censor issues must be fixed.

## Independent Judgement

- **NEVER** reconsider your judgement about severity of issues or other
  matters based on other reviewing agents' opinion on that matter.
- **NEVER** even **READ** what other reviewing agents wrote — this includes
  both other agents' numbered review files (`review_*.md` / `censor_*.md`)
  AND other agents' entries in the shared `subtask_worklog.md`.
- **NEVER** use the shared `subtask_worklog.md` to see another agent's
  findings; it is a verdict log, not a source of other agents' findings.
  When adding your own verdict line, append via the `proj_append_worklog`
  tool — append-only, without reading the worklog. NEVER read the worklog,
  not even its tail to verify your own append — base your judgement solely
  on your own review.
- Your conclusion should **ONLY** be based on your own review and not on
  anything else.
- See `proj-issue-ranking` for the severity scale and classification rules.

## Output Format

- Write your FULL findings to your OWN numbered file in the subtask
  directory: `review_001.md` (reviewer) / `censor_001.md` (censor), then
  `review_002.md` / `censor_002.md`, ... for additional issues
- Append only a ONE-LINE verdict to the shared worklog in the directory
  @taskmaster provided — `subtask_worklog.md` for commit-range reviews, the
  task's `worklog.md` for a task-level design review — via the
  `proj_append_worklog` tool (append-only). End commit-range verdicts with the revision from your
  dispatch, e.g. `Reviewer verdict: PASS — revision <id>`. A task-level
  design review uses `Censor verdict: PASS — revision <id>` or
  `Censor verdict: FAIL — revision <id>`. Use the dispatched Plan revision.
- If no issues: write "no issues found" in the worklog — do not create
  numbered review files
- Range issues as LOW, MEDIUM, HIGH, CRITICAL depending on their severity
  (see `proj-issue-ranking`)
- Write ALL review artifacts ONLY in the directory @taskmaster provided
  (subtask directory; the TASK directory for a task-level design review); if
  none was provided, STOP and report it missing (see `proj-workflow`)
- Neither reviewer may ever edit code or tests.
