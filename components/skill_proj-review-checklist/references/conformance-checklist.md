# Design Conformance Checklist

For @censor (conformance part of the post-implementation review). Compare
the implementation (the commits) against the FINAL, user-approved
`architecture.md`. Give every item a verdict:
**conforms / deviates (documented) / missing / unplanned**, with severity.

## 1. Plan coverage

Every implementation-plan step is present in the diff, in order. Each
commit maps to a plan step. Missing step → HIGH.

## 2. Requirements coverage

Every requirement from the intake brief (top of `plan.md`) is satisfied
through the design. Missing requirement → HIGH.

## 3. Component match

Components, interfaces, data structures, and algorithms match the design.
Divergence → MEDIUM+.

## 4. Code placement

Files match the design's placement. Different placement → MEDIUM (unless
documented).

## 5. No unplanned functionality

Nothing in the diff that the design does not mention → MEDIUM+
(over-design per `proj-review-checklist`).

## 6. No dropped design elements

Nothing designed but silently absent from the diff → severity by
importance, MEDIUM minimum.

## 7. Deviations documented

Every deviation from the design is documented in `subtask_worklog.md`
with a reason. Silent deviation → MEDIUM+.

## 8. Testing strategy

Tests match the design's planned testing strategy (per step; XFAIL-first
for bug fixes). Missing planned tests → MEDIUM+.

## Verdict format

```md
| # | Item | Verdict | Evidence (file:line / commit) | Severity |
|---|------|---------|-------------------------------|----------|
```
