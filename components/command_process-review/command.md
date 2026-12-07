---
description: "Process review across tasks: read the friction notes and process records, propose changes for the user to decide, keep the change log. Optional argument: since <YYYY-MM-DD>."
agent: taskmaster
---

Run a process review, following `proj-workflow` →
`references/process-review.md`.

$ARGUMENTS

1. Call `proj_process_review()` (with `since=` if the argument gives a
   date) and read it whole; open the worklogs it points to where a note
   needs its context.
2. For each change in `PROJ_HOME/lessons_learned.md` that is due for its
   effect check: compare the expected effect with what the tasks since show,
   and propose retained, rolled back, or not assessed.
3. Append the review to `PROJ_HOME/lessons_learned.md` as a section
   `## Review <today>`: the numbers, the signals, and one proposal per
   signal (format in the reference).
   Not every signal needs a change; a single minor case does not justify a
   new rule.
4. Present the proposals to the user as one list, each with its options
   and your recommendation, and wait for the answers. Do not change any
   agent card, skill or setting yourself.
5. Record the review and every decided change in the tables of
   `PROJ_HOME/lessons_learned.md`, with the user's words.
