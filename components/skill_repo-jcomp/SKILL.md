---
name: repo-jcomp
description: "Navigation overview for the jcomp repo. jcomp is a Graal-based JVMCI compiler using an LLVM backend. Use when working in the jcomp repo to resolve its paths and build flavors or to locate where to look next."
---

# jcomp Repo

## What it is

jcomp is a **Graal-based JVMCI compiler using an LLVM backend** — the
Java compiler component of the OpenJDK platform the team works on. It is
developed and built together with the **OpenJDK** VM and upstream
**llvm**.

## Navigating the repo

- Resolve the repo root, build directory, install directory and build
  flavors through the environment tool — `proj_env(repo="jcomp")` — and
  never hardcode them.
- Identify the top-level layout and the per-flavor build subdirectories
  from that environment/build configuration first; the concrete source
  tree drifts between revisions, so explore the working copy at its
  current revision before relying on any path.
- The build procedure and the order in which dependencies must be built
  are in the `proj-build` skill.

## Related

- `project-map` — the project set and which skill covers each repo.
- `repo-llvm` — the upstream LLVM repo.
