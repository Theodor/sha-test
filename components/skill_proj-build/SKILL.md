---
name: proj-build
description: Build procedures for the LLVM -> jcomp -> OpenJDK toolchain. Covers the configure vs build distinction, dependency order, and when to reconfigure. Use when you need to configure, build, or install any component of the project set.
---

# Build Procedures

## Environment Discovery

Resolve every path, flavor and variable with `proj_env()` before running a
build — never hardcode a path:

| Call | Purpose |
|------|---------|
| `proj_env()` | List all repos and flavors |
| `proj_env(repo="llvm", flavor="debug")` | Full config for a repo+flavor |
| `proj_env(repo="llvm", flavor="debug", kind="build_dir")` | One resolved value |
| `proj_env(repo="jcomp", kind="dependencies")` | Dependency list |
| `proj_env(repo="llvm", kind="worktrees")` | Detect git worktrees (path/head/branch) |

Builds run as ordinary shell commands from the resolved repo/build paths.

## Dependency Order (MANDATORY)

```
LLVM configure+install -> jcomp configure+install -> OpenJDK configure+build
```

**NEVER** build a downstream project without building all upstream
dependencies first.

## Configure vs Build

| Step | When to run | What it does |
|------|-------------|--------------|
| configure(repo, flavor) | Once per flavor, or when the build description changes significantly | Generates build files (cmake / bash configure) |
| build(repo, flavor, target?) | Many times (incremental) | Runs `ninja install` / `make all` |

Configure is rare; build is frequent (after every source change, incremental).
Clean the build directory before a from-scratch rebuild:
clean -> configure -> build.

## When to Rebuild What

| Change made | Rebuild required |
|-------------|------------------|
| LLVM source | rebuild llvm (install), then rebuild jcomp |
| jcomp source | rebuild jcomp only |
| OpenJDK source | rebuild OpenJDK only |
| Neither | no rebuild |

## When to Reconfigure

| Situation | Action |
|-----------|--------|
| First time setup | configure then build |
| Added/removed build variables | configure then build |
| Normal source change | build only (incremental) |
| Build directory corrupted | delete build dir, configure then build |
| Clean rebuild | clean then configure then build |

## Available Flavors

Use `proj_env()` for the live list; the shipped template defines:
- **llvm**: debug, fastdebug, release
- **jcomp**: debug, release
- **openjdk**: fastdebug, release

## Absolute Prohibitions

- **NEVER** build individual libraries or targets — always the full `install`
  (or `test`) target
- **NEVER** skip the dependency chain
