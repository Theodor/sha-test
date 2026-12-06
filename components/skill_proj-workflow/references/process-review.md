Process review (across tasks) — run by @taskmaster on `/process-review`,
between tasks, never in the middle of one.

## When

`proj_process_review(brief=True)` says whether a review is due; @taskmaster
runs it after each final report and, when DUE, offers the review to the
user in that report. It is due:

- after `review_every_tasks` closed tasks (default 10; closed: the task
  has `report.md`) or `review_every_days` days with activity (default 14),
  both in `proj_env.yaml` under `process:`;
- when friction notes in two tasks name the same agent or skill;
- when the same stop happened in two tasks;
- when an earlier change is due for its effect check;
- the first time, after the first closed task.

The user may ask for a review at any time.

## What it reads

The task folders under `PROJ_HOME/tasks/`: the `[FRICTION-NOTE]` lines
with their `cause:` and `want:` in every worklog, the routes (and raises),
approvals and who approved, criterion statuses and waivers, FAIL verdicts,
stops, and `lessons_learned.md`. Friction notes are grouped by the agent
or skill their `cause:` names.

## A proposal

One per signal, in `PROJ_HOME/process_reviews/<YYYY-MM-DD>.md`:

```md
### P1: <short title>

- Signal: <the notes, stops or numbers, with task and file:line>
- Change: <the exact edit: which card, skill or setting, what it says now,
  what it should say>
- Kind: wording (same rule, clearer) | rule (a gate, check, route, stop,
  threshold, criterion, or who decides)
- Expected effect: <what should change in later tasks, and how the next
  review will see it: a number, or the notes stop>
- Check by: <date, or "after N tasks">
- Way back: <how to undo it>
- Options: <apply | apply with changes | not now | drop>; recommendation
```

Keep protection that seems quiet: a rule nobody tripped over is not
evidence that it is useless. A rule that friction notes say "worked"
(caught an error) is kept.

## Who decides, who edits

Every proposal is the user's to decide, wording or rule. The agent cards,
skills and commands come from aij (read-only in the pod); an accepted
change is applied there by the user or the set's maintainer, or in
`proj_env.local.yaml` for a setting. @taskmaster never edits them, and
never weakens a check, gate or route on its own.

## The change log: `PROJ_HOME/process_changes.md`

@taskmaster creates it on the first review and appends to it; the review
check reads the dates.

```md
# Process change log

## Process reviews

| When | Tasks closed | Friction notes | Proposals | Decided |
|---|---|---|---|---|
| 2026-12-06 | 10 | 7 | P1–P3 | P1 apply, P2 not now, P3 drop — user: "<words>" |

## Changes

| When | What changed | Kind | Signal | Expected effect | Check by | Result |
|---|---|---|---|---|---|---|
| 2026-12-06 | `quick_max_lines` 40 → 60 | rule | FOLD-3, FOLD-7 raised to standard for 45 lines | fewer raised routes, no more FAILs | 2027-01-15 | |
```

`Result` stays empty until the effect check: `retained`, `rolled back`,
or `not assessed — <why>, next check <date>`. A change whose `Check by`
date has passed with an empty `Result` makes the next review due.
