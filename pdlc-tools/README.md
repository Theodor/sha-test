# pdlc-tools

Tools for working on the agent set's process against the PDLC methodology.
Not part of aij: nothing here is a component, nothing is rendered into the
agents' configuration, and aij's checks and tests do not cover it.

- [`pdlc-diagrams/`](pdlc-diagrams/SKILL.md) — the JDK team's process
  against the whole PDLC methodology, built from one source file: the
  methodology's cycle as a generic flow, the team's flow with the same
  numbered steps and names, and a map by step. Instructions (usable as an
  agent skill), scripts, the original style examples, and the current set.

## The current diagrams

In [`pdlc-diagrams/current/`](pdlc-diagrams/current/), committed with each
change so they can always be looked at:

- [review page](pdlc-diagrams/current/2026-12-08c-aij-review.html): both
  flows side by side, the map below (open in a browser);
- [generic flow](pdlc-diagrams/current/2026-12-08c-pdlc-generic-flow.png),
  [JDK team's flow](pdlc-diagrams/current/2026-12-08c-aij-flow.png),
  [map](pdlc-diagrams/current/2026-12-08c-aij-methodology.png) (PNG;
  SVG/HTML next to them);
- the source they are built from:
  [`2026-12-08c-aij-cycle.json`](pdlc-diagrams/current/2026-12-08c-aij-cycle.json).

To use `pdlc-diagrams` as a skill, copy or link the folder into the agent's
skills directory (e.g. `~/.claude/skills/` for Claude Code, or an OpenCode
skills directory). Its `SKILL.md` has the usual front matter.
