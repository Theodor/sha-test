---
description: Configure, build, or rebuild projects in the LLVM -> jcomp -> OpenJDK chain. Use /build llvm fastdebug, /build all, /build configure jcomp release, /build rebuild llvm release.
agent: developer
---

Configure and/or build the toolchain.

**Arguments**: $ARGUMENTS

Parse arguments:
- First token: action (optional, default "build"). "configure" = only configure, "build" = only build, "all" = configure then build, "rebuild" = clean build dir, then configure, then build
- Repo name: llvm, jcomp, openjdk, or "all"
- Flavor: debug, fastdebug, release (optional, default: all flavors for that repo)

Follow the `proj-build` skill. Use `proj_env()` to discover the repo paths,
flavors and dependencies, then run the configure/build commands as shell
commands in dependency order.

Examples:
- `/build llvm fastdebug` → configure+build llvm fastdebug
- `/build configure llvm release` → configure only
- `/build all llvm fastdebug` → configure then build
- `/build rebuild llvm release` → clean, configure, build
- `/build all` → configure+build all repos in dependency order for all flavors
