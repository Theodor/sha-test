Failure review `failure.md` — written in the task folder after a hotfix
(or when the user asks after any failure that got past the team). Its aim
is not blame: it is the protection that now catches the same failure
without anyone remembering it.

```md
# Failure review: <date> <short title>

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
- [ ] Rule: <the costly rule this failure broke, for `PROJ_HOME/invariants.md` (`references/rules-registry.md`) — a proposal for the user, or "not needed — <why>">
- [ ] Same kind elsewhere: <other places with the same defect, fixed here or as follow-ups>
- [ ] Process: <a change to a route, review checklist or skill — as a proposal for the next process review, not edited here>
```

Each item ends done, or "not needed — <why>", or as a `Debt:` line in
`worklog.md`. A change to the team's cards or skills is the user's
decision (`references/process-review.md`).
