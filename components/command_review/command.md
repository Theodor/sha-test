---
description: "Trigger a full review cycle: reviewer + censor on current changes."
agent: taskmaster
---

Run a full review cycle on the current subtask's changes.

Follow the review cycle from the `proj-workflow` skill: call @reviewer and
@censor (they can run in parallel). If either finds issues, have @developer
fix them (amend the commit), then re-review. Only proceed when both pass with
no issues.
