---
name: proj-perf-analysis
description: Methodology for performance analysis of the OpenJDK VM and jcomp (a Graal-based JVMCI compiler using an LLVM backend) — measurement planning, fairness validation, gap quantification, isolation, profiling, confirmation, and reporting. Use when characterizing workload performance, explaining why builds or configurations differ, or investigating a performance regression.
---

# Performance Analysis Methodology

Generic, tool-agnostic methodology for measuring and explaining
performance over the **OpenJDK** VM, **jcomp** (a Graal-based JVMCI
compiler using an LLVM backend), and **llvm**. Tool mechanics live with
the tools; this skill defines the process, the hygiene rules, and the
reporting standard.

## Process

0. **Clarify** — classify the request:
   - *Workload characterization* — describe performance (CPU, GC,
     compilation, allocation)
   - *Gap investigation* — explain a difference between builds,
     configurations, or runs
   - *Regression investigation* — acceptable before change X, degraded
     after
   Collect inputs: builds (and paths), workloads, hosts, any existing
   results, expected vs observed. If inputs are missing or ambiguous,
   ask before measuring.
1. **Check existing work** — search the findings log
   (`proj_findings(query=…)`) and look for prior analyses and result
   datasets. Start from them, but they hold for their setup: measure
   again where the build, host, flags or workload differ, and say in
   `perf_log.md` which earlier results you rely on. Before the first run, write the
   metric, baseline, noise and the gap that would confirm or refute the
   hypothesis in `perf_log.md`.
2. **Validate fairness** — before trusting any gap:
   - same host model and frequency policy (fixed frequency; no
     turbo/boost variation), comparable load
   - same benchmark version, workload set, run duration, and warmup
   - same configuration except the one variable under study
   - run-to-run variance is known (3+ reruns)
   - a gap within run-to-run variance is noise — report it as noise and
     stop
3. **Plan** — the minimal measurement set that answers the question; one
   result directory per campaign; a reproducibility script capturing
   each exact run command.
4. **Get approval** — present the plan (builds, workloads,
   configurations, hosts, reruns, expected runtime, results directory,
   and the question each measurement answers) before execution. New
   significant campaigns get the same approval.
5. **Quantify** — per-workload gap (percent, direction) and total gap;
   identify the workloads that dominate; every number carries a link to
   its source artifact.
6. **Isolate** — narrow the funnel ONE variable at a time: suite →
   workload → phase (warmup vs steady state; GC vs CPU vs compilation)
   → configuration A/B → build bisection between last-known-good and
   first-bad.
7. **Profile** — collect diagnostics on the isolated workload: OS
   sampling counters, folded-stack profiles / flame graphs,
   GC/allocation metrics, compilation coverage and deoptimization events
   (see "Profiling techniques").
8. **Hypothesize** — form the root-cause hypothesis from profiling
   evidence.
9. **Confirm** — a targeted measurement that flips the cause on and off
   (flag A/B, build A/B): the gap should disappear and reappear. Without
   confirmation, report confidence as at most "strong indication".
10. **Document** — write `perf_analysis.md` with its result line:
    `Result: confirmed | refuted | strong indication | inconclusive — <one
    line>`. A gap inside the noise is a result (refuted or inconclusive),
    and goes to the findings log like any other.
11. **Iterate** — hypothesis wrong, return to step 7.

## Profiling techniques (generic)

- **OS sampling** — `perf stat` for aggregate counters (IPC, cache and
  branch misses, context switches); `perf record` + `perf script` for
  sampled stacks (verify privileges first).
- **Flame graphs** — collapse sampled stacks to `frame;frame;...;count`
  folded form, then render or compare. A flame graph visualizes samples;
  it is not a causal claim.
- **VM diagnostics** — GC logging (`-Xlog:gc*`; on JDK 8
  `-XX:+PrintGCDetails -XX:+PrintGCDateStamps`), compilation logging
  (`-XX:+PrintCompilation`, `-XX:+PrintInlining`), `jstat`, `jcmd`.
- **Allocation profiling** — allocation rate, promotion, heap behavior.
- **Sampling profilers** — async profilers, where installed (verify
  first; not assumed present).

Do NOT invent VM flags: use only flags documented here or verified in
the target build's sources. Record the exact commands and tool versions
with every measurement.

## Benchmark hygiene & statistical validity

- Same host, same frequency policy, same workload, same duration, same
  warmup; only the variable under study differs.
- Know the run-to-run variance; a gap inside it is noise.
- 3+ reruns where the comparison depends on it; report spread, not a
  single number.
- Stable, idle host; one campaign in one shared result directory, all
  compared sides together.
- A result without its source artifact (run directory, log, raw output)
  is not evidence.

## Facts vs inference

- **Interpretation is not measurement** — label any interpretive or
  derived layer as interpretation, distinct from raw tool output.
- Values the tools did not emit directly (attributions, mappings,
  bucketing, rollups derived from tool output) are interpretations of
  the evidence and must never be presented in the same voice as a
  measured result.
- Report the negative result as a result: "no gap beyond noise",
  "artifact missing", "run failed" are valid findings.

## Report skeleton (`perf_analysis.md`)

- Question and scope
- Setup: host(s), build(s) and path(s), flags, workload(s), duration
- Exact commands used
- Raw metrics and normalized summaries, each linked to its source
  artifact
- Interpretation (labeled) — root cause, confidence (confirmed /
  strong indication / inconclusive), recommendations
- Working notes (`perf_log.md`): plan, measurement specs, results
  received, hypotheses and how each was checked.

## Rules

- **Never fix code** — findings and recommendations only.
- Every reported measurement includes a link to its source data.
- Measure only what the dispatch asks for — no campaign on your own
  initiative.
- Reproducibility: stable host, same configuration, reruns; capture the
  exact commands and tool versions.
- Use `/tmp/opencode` for scratch files — never `/tmp` directly.
