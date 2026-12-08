---
description: Run tests for the toolchain. Supports lit tests (LLVM/jcomp) and jtreg (OpenJDK).
agent: developer
---

Run tests for the toolchain.

**Arguments**: $ARGUMENTS

Use `proj_env()` to discover available repos and flavors, then run the
project's own test driver as a shell command (see the `proj-test` skill).

## LLVM / jcomp

- `/test llvm [flavor]` → run the full LLVM lit suite for the flavor
- `/test jcomp [flavor]` → run the full jcomp lit suite for the flavor
- If no argument: run the llvm + jcomp suites for all available flavors

## OpenJDK

- `/test jtreg <path> [flavor]` → run jtreg for the given test path
  - Common paths: `test/hotspot/jtreg/compiler`, `test/hotspot/jtreg/gc`,
    `test/hotspot/jtreg/runtime`, `test/jdk`
- `/test jtreg all [flavor]` → full hotspot jtreg suite
- If no argument: run `test/hotspot/jtreg` for the default flavor (fastdebug)

## All

- `/test all [flavor]` → run the full test scope for the flavor
