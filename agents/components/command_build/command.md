---
description: Configure, build, or rebuild projects in the LLVM -> jcomp -> OpenJDK chain. Use /build llvm fastdebug, /build all, /build configure jcomp release, /build rebuild llvm release.
---

Configure and/or build a project.

**Arguments**: $ARGUMENTS

Parse arguments:
- First token: action (optional, default "build"). "configure" = only configure, "build" = only build, "all" = configure then build, "rebuild" = clean build dir, then configure, then build
- Repo name: llvm, jcomp, openjdk, or "all"
- Flavor: debug, fastdebug, release (optional, default: all flavors for that repo)

Follow the `proj-build` skill. Discover available repos and flavors from
the repo components' configuration (`components/repo_*/repo.yaml`)
before building.

Examples:
- `/build llvm fastdebug`
- `/build configure llvm release`
- `/build all llvm fastdebug`
- `/build rebuild llvm release`
- `/build all` -> configure+build all repos in dependency order for all flavors
