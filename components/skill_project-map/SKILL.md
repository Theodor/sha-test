---
name: project-map
description: "Map of the project repositories the harness works on — the OpenJDK VM, jcomp (a Graal-based JVMCI compiler using an LLVM backend), and llvm — where each lives under PROJ_HOME and which skill covers it. Use to orient in the project set or find the right repo skill."
---

# Project Map

The team works over three repositories, each cloned under `PROJ_HOME`.

| Repo | What it is | Repo skill |
|---|---|---|
| `openjdk` | The OpenJDK VM. | — |
| `jcomp` | A Graal-based JVMCI compiler using an LLVM backend. | `repo-jcomp` |
| `llvm` | Upstream LLVM. | `repo-llvm` |

Resolve each repo's actual location, build directory, install directory
and build flavors through the environment tool (`proj_env(repo="<name>")`)
— they are configuration-driven; never hardcode paths.

Load the matching repo skill when working inside a repository. For the
build procedure see `proj-build`; for the coordination workflow see
`proj-workflow`.
