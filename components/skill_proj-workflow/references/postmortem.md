Post-mortem `postmortem.md` — in the task folder. @taskmaster offers one
after any task (timings, what went well, what went wrong, lessons) and
writes it if the user accepts. It is owed, not offered, after a hotfix and
when a failure got past the team (the user may also ask for one): then it
has the failure sections below. Its aim is not blame: it is the protection
that now catches the same failure without anyone remembering it.

```md
# Post-mortem: <date> <short title>

## Timings and what went well

<the cycle's timings (intake, approvals, reviews, tests); what worked —
optional when the post-mortem is owed for a failure>

## What happened

<two or three factual sentences: what failed, for whom, since when>

## Timeline

| Time | Event | Source |
|---|---|---|

## Cause

Immediate cause: <the concrete defect>
Why it got through: <the test, review step or check that should have caught it, and why it did not>

## What we change

- [ ] Protection: <the test or check that now fails on this defect — show it fails on the bad commit and passes on the fix; where it runs>
- [ ] Rule: <the costly rule this failure broke, for `PROJ_HOME/invariants.md` (`references/rules-registry.md`) — a proposal for the user; on their decision `proj_add_rule`; or "not needed — <why>">
- [ ] Same kind elsewhere: <other places with the same defect, fixed here or as follow-ups>
- [ ] Process: <a change to a route, review checklist or skill — as a proposal for the next process review, not edited here>
```

For a failure, each item ends done, or "not needed — <why>", or as a
`Debt:` line in `worklog.md`. A change to the team's cards or skills is the
user's decision (`references/process-review.md`). Lessons about the
instructions themselves go, as usual, through friction notes into
`lessons_learned.md`.
