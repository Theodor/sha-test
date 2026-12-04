---
name: repo-llvm
description: "Navigation guide for the llvm repo: directory layout, the pass pipeline and pass registration, the lit/FileCheck test structure, and LLVM's layering rules. Use when working in the llvm repo on IR, analysis, transforms, or tests."
---

# LLVM Repo - Navigation Guide

## Purpose

This repo is the LLVM project. Standard LLVM subproject layout applies.

## Directory Structure

```
include/llvm/       public headers, one subtree per layer (IR, Analysis,
                    Transforms, CodeGen, ...)
lib/                implementations mirroring include/llvm/
  IR/               core IR (values, types, instructions, verifier)
  Analysis/         analyses
  Transforms/       optimization passes
  Passes/           pass pipeline construction and registration
test/               lit/FileCheck suite, mirroring lib/ and include/
tools/              command-line tools (opt, llc, ...)
```

Confirm the actual layout with `ls`/`glob` before relying on a path.

## Pass Pipeline and Registration

- Passes implement the new pass manager interface and are scheduled by
  the `PassBuilder`.
- Pass names are registered in `lib/Passes/PassRegistry.def` (module /
  function / loop / CGSCC categories).
- Run a pipeline standalone with `opt -passes=<pipeline>`.
- Debug pipeline ordering with `opt -debug-pass-manager` (the standard
  LLVM flag).

## Test Structure

LLVM tests are lit/FileCheck tests under `test/`:

- `.ll` / `.mir` inputs with `RUN:` and `CHECK:` lines
- FileCheck expectations can be regenerated with `update_test_checks.py`
  / `update_analyze_test_checks.py`

## Build

Resolve build paths and flavors from the repo's component configuration
(`components/repo_llvm/repo.yaml`); build via cmake + ninja
(`ninja install`). See the `proj-build` skill for the dependency order.

## Conventions

- Layering: `IR` must not include `Analysis`/`Transforms` headers;
  `Analysis` must not include `Transforms` headers.
- Deterministic output, clang-format and TODO/FIXME rules: see
  `proj-code-conventions`.
