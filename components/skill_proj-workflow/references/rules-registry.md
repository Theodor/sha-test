The rule registry `PROJ_HOME/invariants.md` — the few rules whose
violation is expensive (a miscompile, a format users rely on, a crash in
every launch), each tied to the code it governs and the check that
enforces it, so the next change that touches the code rechecks the rule.

## Format

```md
# Rules

## INV-1: <the rule in one line, in the owner's words>
- Level: critical | important
- Paths: jcomp/src/fold.c, llvm/lib/Target/X86/**   (globs relative to PROJ_HOME)
- Check: <the test or check that fails when the rule is broken, e.g. `make test` (fold.t)>
- Why: <what it costs when broken>
- Owner: <who agrees to changing it>
- Unprotected: <what the check does not cover, or none>
- Since: <date> — <where it came from: a failure review, the owner>
```

## How it is used

- `proj_change_map` lists the rules whose `Paths` the diff touches. A
  touched `critical` rule raises the floor to standard; if behaviour there
  changes, the route is strict.
- Each touched rule needs a status before the final report: @tester runs
  its `Check` and writes `Rule INV-1: kept — <check, result>`; for a rule
  without a runnable check, @censor's review states it and @taskmaster
  records it. `broken` blocks the report.
- A change that means to change a rule needs the user's words:
  `Rule INV-1: changed — user: "<words>"`, and the entry is updated in the
  same task.

## Who adds rules

The user, or a failure review (`references/failure-review.md`, row Rule),
as a proposal the user decides — a rule adds a required check. @taskmaster
writes `invariants.md` only from the user's decision. Keep it short: a
rule that is cheap to break does not belong here.
