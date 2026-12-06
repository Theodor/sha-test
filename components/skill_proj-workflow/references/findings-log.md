The findings log `PROJ_HOME/findings.md` — the results of research, shared
across tasks, so that a question answered once is not measured again and a
wrong answer is not relied on.

## Who writes it, who reads it

- @taskmaster adds one row per research result when an investigation or
  a perf analysis ends: confirmed, refuted, strong indication and
  inconclusive alike. A bug investigation's root cause is a finding too.
- Everyone searches it before research or a design:
  `proj_findings(query="<words>")` lists matching rows, withdrawn and
  replaced ones first, and gives the next free ID.
- A result later shown wrong is not deleted: change its state to
  `withdrawn: <why>` or `replaced by F-NNNN`, so a search shows the warning.

## Format

@taskmaster creates the file with this header on the first row:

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
  a task's rows by its folder name here.
- A `|` inside a cell is written `\|`.
