---
description: Run tests for the project repos. Supports lit tests (LLVM/jcomp) and jtreg (OpenJDK). Use /test llvm, /test jcomp, /test jtreg compiler.
---

Run tests for the project repos.

**Arguments**: $ARGUMENTS

Select the appropriate test approach based on the arguments; follow the
`proj-test` skill for the test procedures and scoping rules.

- `/test llvm [flavor]` - LLVM lit tests
- `/test jcomp [flavor]` - jcomp tests
- `/test jtreg <path> [flavor]` - jtreg tests
  - Common paths: `test/hotspot/jtreg/compiler`, `test/hotspot/jtreg/gc`,
    `test/hotspot/jtreg/runtime`, `test/jdk`
- `/test jtreg all [flavor]` - full hotspot jtreg suite
- If no argument: run the default scope for all available flavors
  (typical developer check)
- `/test all [flavor]` - run the full test scope
