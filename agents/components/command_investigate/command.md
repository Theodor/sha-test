---
description: "Investigate a bug: reproduce, hypothesize, confirm root cause. Pass a bug description as argument."
agent: taskmaster
---

Investigate the following:

$ARGUMENTS

Delegate to @investigator following the `proj-bug-investigation` skill.

Write the investigation report to
`PROJ_HOME/tasks/<KEY>-investigation/investigation.md`.

After investigation completes, report findings and assign the fix
to @developer if appropriate.
