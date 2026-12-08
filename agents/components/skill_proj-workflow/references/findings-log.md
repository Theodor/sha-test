The findings log `PROJ_HOME/findings.md` — the results of research, shared
across tasks, so that research starts from what is already known and a
wrong answer is not relied on.

A finding holds for its setup (build, commit, host, flags, workload), and the
setup is rarely pinned completely. It is a starting point, never a reason
not to measure: reuse it when this task's conditions match its setup, and
run the measurement or investigation again when they differ, when the
result matters to a decision, or when it is in question. The plan says
which findings it relies on and which it checks again.

## Who writes it, who reads it

- @taskmaster adds one row per research result when an investigation or
  a perf analysis ends, with `proj_add_finding`: confirmed, refuted,
  strong indication and inconclusive alike. A bug investigation's root
  cause is a finding too. The tool picks the ID, writes the date, escapes
  `|`, and refuses a row whose record file does not exist. Nobody edits
  the file by hand or with a shell command.
- Everyone searches it before research or a design:
  `proj_findings(query="<words>")` lists matching rows, withdrawn and
  replaced ones first, and gives the next free ID.
- A result later shown wrong is not deleted: `proj_set_finding_state`
  changes its state to `withdrawn: <why>` or `replaced by F-NNNN`, so a
  search shows the warning.

## Format

The first `proj_add_finding` creates the file with this header:

```md
# Findings log

| No. | Date | Area | Question or hypothesis | Result | Key number or evidence | Setup | State | Record |
|---|---|---|---|---|---|---|---|---|
| F-0001 | 2026-12-06 | jcomp fold.c | Is the long shift count masked before folding? | refuted: unmasked, UBSan at 65 | `make test`: 1 UBSan line | jcomp e564af4, fastdebug | in force | FOLD-1/001_Investigate/investigation.md |
```

- **Result**: the `Result:` line of the report, in a few words.
- **Key number or evidence**: the number or observation the result rests
  on, with its noise for a measurement.
- **Setup**: build, commit, host, flags — what someone needs to tell
  whether it still applies.
- **State**: `in force`, `in question: <why>`, `withdrawn: <why>`,
  `replaced by F-NNNN`, `obsolete: <why>` (the code changed).
- **Record**: the task folder and the report file; the records check finds
  a row for each investigation.md and perf_analysis.md by its exact record path.
- A `|` inside a cell is written `\|` (the tool does it).
