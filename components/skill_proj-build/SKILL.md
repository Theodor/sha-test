---
name: proj-build
description: Build procedures for the LLVM -> jcomp -> OpenJDK toolchain. Covers the configure vs build distinction, dependency order, and when to reconfigure. Use when you need to configure, build, or install any component of the project set.
---

# Build Procedures

## Dependency Order (MANDATORY)

```
LLVM configure+install -> jcomp configure+install -> OpenJDK configure+build
```

OpenJDK builds (fastdebug/release flavors) have no LLVM/jcomp
dependency. jcomp builds require LLVM.

**NEVER** build a downstream project without building all upstream
dependencies first.

## Configure vs Build

| Step | When to run | What it does |
|------|------------|--------------|
| configure(repo, flavor) | Once per flavor, or when the build description changes significantly | Generates build files (cmake / bash configure) |
| build(repo, flavor) | Many times (incremental) | Runs `ninja install` or `make all` |

Configure is rare (once, or when the build description changes
significantly). Build is frequent (after every source change,
incremental). Clean the build directory before a from-scratch rebuild:
clean -> configure -> build.

## When to Rebuild What

| Change made | Rebuild required |
|-------------|------------------|
| LLVM source | rebuild llvm (install), then rebuild jcomp |
| jcomp source | rebuild jcomp only |
| OpenJDK source | rebuild OpenJDK only |
| Neither | no rebuild needed |

## When to Reconfigure

| Situation | Action |
|-----------|--------|
| First time setup | configure then build |
| Added/removed build variables | configure then build |
| Normal source change | build only (incremental) |
| Build directory corrupted | delete build dir, configure then build |
| Build from scratch / clean rebuild | clean then configure then build (or `/build rebuild`) |

## Available Flavors

Resolve the live list from the repo components' configuration
(`components/repo_*/repo.yaml`); the shipped catalog defines:
- **llvm**: debug, fastdebug, release
- **jcomp**: debug, fastdebug, release
- **openjdk**: fastdebug, release

## Absolute Prohibitions

- **NEVER** build individual libraries or targets - always the full
  `install` (or `test`) target
- **NEVER** skip the dependency chain
